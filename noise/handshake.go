package noise

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

// protocolName фиксирует набор примитивов. Он подмешивается в состояние
// рукопожатия, поэтому стороны с разными версиями просто не сойдутся.
const protocolName = "Noise_IK_25519_ChaChaPoly_SHA256"

const tagSize = chacha20poly1305.Overhead

// Размеры сообщений рукопожатия без учёта полезной нагрузки.
const (
	// InitiatorMsgOverhead = эфемерный ключ + зашифрованный статический ключ + тег нагрузки.
	InitiatorMsgOverhead = KeySize + (KeySize + tagSize) + tagSize
	// ResponderMsgOverhead = эфемерный ключ + тег нагрузки.
	ResponderMsgOverhead = KeySize + tagSize
)

// ErrHandshakeFailed возвращается, когда рукопожатие не сошлось: чужой ключ,
// битые данные или подмена сообщения.
var ErrHandshakeFailed = errors.New("noise: рукопожатие не удалось")

// symmetricState — состояние Noise: цепочный ключ, хеш стенограммы и
// текущий ключ шифрования сообщений рукопожатия.
type symmetricState struct {
	ck     [32]byte
	h      [32]byte
	k      [32]byte
	hasKey bool
}

func newSymmetricState(prologue []byte, responderStatic PublicKey) *symmetricState {
	s := &symmetricState{}
	// Имя протокола короче 32 байт, поэтому дополняется нулями (Noise §5.2).
	copy(s.h[:], protocolName)
	s.ck = s.h

	s.mixHash(prologue)
	// Пре-сообщение IK: инициатор заранее знает статический ключ ответчика.
	s.mixHash(responderStatic[:])
	return s
}

func (s *symmetricState) mixHash(data []byte) {
	sum := sha256.New()
	sum.Write(s.h[:])
	sum.Write(data)
	copy(s.h[:], sum.Sum(nil))
}

func (s *symmetricState) mixKey(ikm [32]byte) {
	out := hkdf(s.ck, ikm[:], 2)
	s.ck = out[0]
	s.k = out[1]
	s.hasKey = true
}

// encryptAndHash шифрует нагрузку текущим ключом рукопожатия, используя
// хеш стенограммы как associated data, и подмешивает шифротекст в хеш.
func (s *symmetricState) encryptAndHash(plaintext []byte) ([]byte, error) {
	if !s.hasKey {
		s.mixHash(plaintext)
		return plaintext, nil
	}
	aead, err := chacha20poly1305.New(s.k[:])
	if err != nil {
		return nil, err
	}
	// Каждое сообщение рукопожатия шифруется свежим ключом из mixKey,
	// поэтому нулевой nonce здесь корректен (Noise §5.1).
	ct := aead.Seal(nil, zeroNonce[:], plaintext, s.h[:])
	s.mixHash(ct)
	return ct, nil
}

func (s *symmetricState) decryptAndHash(ciphertext []byte) ([]byte, error) {
	if !s.hasKey {
		s.mixHash(ciphertext)
		return ciphertext, nil
	}
	aead, err := chacha20poly1305.New(s.k[:])
	if err != nil {
		return nil, err
	}
	pt, err := aead.Open(nil, zeroNonce[:], ciphertext, s.h[:])
	if err != nil {
		return nil, ErrHandshakeFailed
	}
	s.mixHash(ciphertext)
	return pt, nil
}

// chainKey возвращает итоговый цепочный ключ рукопожатия — корень,
// из которого выводится нулевая эпоха и все последующие ротации.
func (s *symmetricState) chainKey() [32]byte { return s.ck }

var zeroNonce [chacha20poly1305.NonceSize]byte

// hkdf — вариант HKDF из спецификации Noise (§4.3): HMAC-SHA256 в режиме
// extract-then-expand с однобайтовыми счётчиками.
func hkdf(ck [32]byte, ikm []byte, outputs int) [][32]byte {
	prk := hmacSum(ck[:], ikm)

	res := make([][32]byte, 0, outputs)
	var prev [32]byte
	for i := 1; i <= outputs; i++ {
		var input []byte
		if i > 1 {
			input = append(input, prev[:]...)
		}
		input = append(input, byte(i))
		prev = hmacSum(prk[:], input)
		res = append(res, prev)
	}
	return res
}

func hmacSum(key, data []byte) [32]byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

// Initiator ведёт клиентскую половину рукопожатия IK.
type Initiator struct {
	state         *symmetricState
	staticPriv    PrivateKey
	ephemeralPriv PrivateKey
	remoteStatic  PublicKey
	done          bool
}

// NewInitiator готовит рукопожатие к серверу с известным статическим ключом.
func NewInitiator(staticPriv PrivateKey, remoteStatic PublicKey, prologue []byte) *Initiator {
	return &Initiator{
		state:        newSymmetricState(prologue, remoteStatic),
		staticPriv:   staticPriv,
		remoteStatic: remoteStatic,
	}
}

// WriteMessage1 формирует первое сообщение: e, es, s, ss.
// payload шифруется уже аутентифицированным ключом и виден только серверу.
func (i *Initiator) WriteMessage1(payload []byte) ([]byte, error) {
	ephPriv, ephPub, err := GenerateKey()
	if err != nil {
		return nil, err
	}
	i.ephemeralPriv = ephPriv

	msg := make([]byte, 0, KeySize+KeySize+tagSize+len(payload)+tagSize)
	msg = append(msg, ephPub[:]...)
	i.state.mixHash(ephPub[:])

	// es: эфемерный ключ инициатора со статическим ключом ответчика.
	es, err := dh(ephPriv, i.remoteStatic)
	if err != nil {
		return nil, err
	}
	i.state.mixKey(es)

	staticPub, err := i.staticPriv.Public()
	if err != nil {
		return nil, err
	}
	encStatic, err := i.state.encryptAndHash(staticPub[:])
	if err != nil {
		return nil, err
	}
	msg = append(msg, encStatic...)

	// ss: статические ключи обеих сторон — отсюда берётся аутентификация клиента.
	ss, err := dh(i.staticPriv, i.remoteStatic)
	if err != nil {
		return nil, err
	}
	i.state.mixKey(ss)

	encPayload, err := i.state.encryptAndHash(payload)
	if err != nil {
		return nil, err
	}
	return append(msg, encPayload...), nil
}

// ReadMessage2 разбирает ответ сервера и завершает рукопожатие,
// возвращая расшифрованную нагрузку и нулевую эпоху ключей.
func (i *Initiator) ReadMessage2(msg []byte) (payload []byte, epoch Epoch, err error) {
	if i.done {
		return nil, epoch, errors.New("noise: рукопожатие уже завершено")
	}
	if len(msg) < ResponderMsgOverhead {
		return nil, epoch, fmt.Errorf("%w: ответ длиной %d байт", ErrHandshakeFailed, len(msg))
	}

	var remoteEph PublicKey
	copy(remoteEph[:], msg[:KeySize])
	i.state.mixHash(remoteEph[:])

	// ee, se — оба используют эфемерный ключ ответчика.
	ee, err := dh(i.ephemeralPriv, remoteEph)
	if err != nil {
		return nil, epoch, err
	}
	i.state.mixKey(ee)

	se, err := dh(i.staticPriv, remoteEph)
	if err != nil {
		return nil, epoch, err
	}
	i.state.mixKey(se)

	payload, err = i.state.decryptAndHash(msg[KeySize:])
	if err != nil {
		return nil, epoch, err
	}

	i.done = true
	return payload, DeriveEpoch(i.state.chainKey(), 0), nil
}

// Responder ведёт серверную половину рукопожатия IK.
type Responder struct {
	state        *symmetricState
	staticPriv   PrivateKey
	remoteStatic PublicKey
	remoteEph    PublicKey
	read         bool
}

// NewResponder готовит рукопожатие на стороне сервера.
func NewResponder(staticPriv PrivateKey, prologue []byte) (*Responder, error) {
	staticPub, err := staticPriv.Public()
	if err != nil {
		return nil, err
	}
	return &Responder{
		state:      newSymmetricState(prologue, staticPub),
		staticPriv: staticPriv,
	}, nil
}

// ReadMessage1 разбирает первое сообщение и возвращает статический ключ
// клиента вместе с нагрузкой. Ключ ещё не проверен по списку доступа —
// это задача вызывающего кода, но криптографически он уже подтверждён.
func (r *Responder) ReadMessage1(msg []byte) (remoteStatic PublicKey, payload []byte, err error) {
	if len(msg) < InitiatorMsgOverhead {
		return PublicKey{}, nil, fmt.Errorf("%w: сообщение длиной %d байт", ErrHandshakeFailed, len(msg))
	}

	copy(r.remoteEph[:], msg[:KeySize])
	r.state.mixHash(r.remoteEph[:])

	es, err := dh(r.staticPriv, r.remoteEph)
	if err != nil {
		return PublicKey{}, nil, err
	}
	r.state.mixKey(es)

	encStatic := msg[KeySize : KeySize+KeySize+tagSize]
	staticPlain, err := r.state.decryptAndHash(encStatic)
	if err != nil {
		return PublicKey{}, nil, err
	}
	copy(r.remoteStatic[:], staticPlain)

	ss, err := dh(r.staticPriv, r.remoteStatic)
	if err != nil {
		return PublicKey{}, nil, err
	}
	r.state.mixKey(ss)

	payload, err = r.state.decryptAndHash(msg[KeySize+KeySize+tagSize:])
	if err != nil {
		return PublicKey{}, nil, err
	}

	r.read = true
	return r.remoteStatic, payload, nil
}

// WriteMessage2 формирует ответ (e, ee, se) и завершает рукопожатие,
// возвращая нулевую эпоху ключей.
func (r *Responder) WriteMessage2(payload []byte) (msg []byte, epoch Epoch, err error) {
	if !r.read {
		return nil, epoch, errors.New("noise: первое сообщение ещё не прочитано")
	}

	ephPriv, ephPub, err := GenerateKey()
	if err != nil {
		return nil, epoch, err
	}
	msg = append(msg, ephPub[:]...)
	r.state.mixHash(ephPub[:])

	ee, err := dh(ephPriv, r.remoteEph)
	if err != nil {
		return nil, epoch, err
	}
	r.state.mixKey(ee)

	se, err := dh(ephPriv, r.remoteStatic)
	if err != nil {
		return nil, epoch, err
	}
	r.state.mixKey(se)

	encPayload, err := r.state.encryptAndHash(payload)
	if err != nil {
		return nil, epoch, err
	}
	msg = append(msg, encPayload...)

	return msg, DeriveEpoch(r.state.chainKey(), 0), nil
}
