package noise

import (
	"fmt"
	"sync"
)

// maxLiveEpochs — сколько поколений держится одновременно.
//
// Во время ротации их два: на новом уже шифруем, на старом ещё долетают
// пакеты, отправленные до переключения. Третий слот — запас на случай,
// когда ротация начинается прежде, чем осела предыдущая.
const maxLiveEpochs = 3

// Keyring хранит живые поколения ключей дата-плейна.
//
// Шифруется всегда одним поколением, а расшифровывается любым живым:
// датаграммы теряют порядок, и кадр, отправленный до переключения,
// вполне может прийти после него. Без этого каждая ротация стоила бы
// пачки потерянных пакетов.
type Keyring struct {
	mu       sync.RWMutex
	sessions []*Session // в порядке добавления, самый старый первым
	sending  *Session
}

// NewKeyring создаёт связку с единственным поколением.
func NewKeyring(initial *Session) *Keyring {
	return &Keyring{sessions: []*Session{initial}, sending: initial}
}

// Accept добавляет поколение для приёма, не трогая то, чем шифруем.
// Так принимающая сторона готова к новым кадрам до того, как отправитель
// на них переключится.
func (k *Keyring) Accept(s *Session) {
	k.mu.Lock()
	defer k.mu.Unlock()

	for i, existing := range k.sessions {
		if existing.epoch == s.epoch {
			// Повторная ротация в тот же номер — заменяем ключи целиком.
			k.sessions[i] = s
			return
		}
	}

	k.sessions = append(k.sessions, s)
	if len(k.sessions) > maxLiveEpochs {
		// Вытесняем самое старое поколение. Если именно им сейчас шифруем,
		// значит ротации идут быстрее, чем сходятся стороны, — тогда лучше
		// оборвать соединение, чем молча остаться без ключа отправки.
		k.sessions = k.sessions[1:]
	}
}

// UseForSending переключает шифрование на указанное поколение.
func (k *Keyring) UseForSending(epoch uint8) error {
	k.mu.Lock()
	defer k.mu.Unlock()

	for _, s := range k.sessions {
		if s.epoch == epoch {
			k.sending = s
			return nil
		}
	}
	return fmt.Errorf("%w: поколение %d не установлено", ErrWrongEpoch, epoch)
}

// SendingEpoch возвращает поколение, которым сейчас шифруются кадры.
func (k *Keyring) SendingEpoch() uint8 {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.sending.epoch
}

// SentFrames возвращает счётчик кадров текущего поколения отправки.
func (k *Keyring) SentFrames() uint64 {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.sending.Frames()
}

// Seal шифрует кадр текущим поколением отправки.
func (k *Keyring) Seal(dst []byte, kind byte, plaintext []byte) ([]byte, error) {
	k.mu.RLock()
	sending := k.sending
	k.mu.RUnlock()

	return sending.Seal(dst, kind, plaintext)
}

// Open расшифровывает кадр тем поколением, которым он зашифрован.
func (k *Keyring) Open(dst, frame []byte) (kind byte, out []byte, err error) {
	if len(frame) < Overhead {
		return 0, nil, fmt.Errorf("%w: кадр длиной %d байт", ErrDecrypt, len(frame))
	}
	epoch, _ := unpackKind(frame[0])

	k.mu.RLock()
	var target *Session
	for _, s := range k.sessions {
		if s.epoch == epoch {
			target = s
			break
		}
	}
	k.mu.RUnlock()

	if target == nil {
		return 0, nil, fmt.Errorf("%w: кадр эпохи %d", ErrWrongEpoch, epoch)
	}
	return target.Open(dst, frame)
}
