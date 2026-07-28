package noise

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// Типы кадров дата-плейна.
const (
	// FrameData несёт один IP-пакет из TUN.
	FrameData byte = 0x01
	// FrameKeepalive — пустой кадр, держит NAT-биндинг живым.
	FrameKeepalive byte = 0x02
	// FrameRekeyInit начинает ротацию: инициатор шлёт свой эфемерный ключ.
	FrameRekeyInit byte = 0x03
	// FrameRekeyAck — ответчик принял новое поколение и шлёт свой ключ.
	FrameRekeyAck byte = 0x04
	// FrameRekeyDone — инициатор переключил отправку на новое поколение.
	FrameRekeyDone byte = 0x05
	// FrameAdminRequest — команда управления от пира-администратора.
	FrameAdminRequest byte = 0x06
	// FrameAdminResponse — ответ сервера на команду управления.
	FrameAdminResponse byte = 0x07
)

// Пороги ротации ключей.
const (
	// RekeyAfterTime — период плановой ротации. Ограничивает объём трафика,
	// который раскрывается при компрометации одного поколения ключей.
	RekeyAfterTime = 5 * time.Minute
	// RekeyAfterFrames — ротация по объёму, если трафик идёт очень плотно.
	RekeyAfterFrames uint64 = 1 << 30
	// RejectAfterTime — после какого простоя без ротации сессия считается
	// протухшей. Сторона, не сумевшая обновить ключи, обязана переподключиться.
	RejectAfterTime = 3 * RekeyAfterTime
)

// HeaderSize — тип кадра с номером эпохи (1) + счётчик (8).
//
// Номер эпохи занимает старшие четыре бита первого байта, тип кадра —
// младшие. Так ротация ключей не удлиняет кадр: MTU туннеля от неё
// не меняется, а получатель по одному байту понимает, каким поколением
// ключей расшифровывать.
const HeaderSize = 1 + 8

// kindMask ограничивает тип кадра младшими четырьмя битами.
const kindMask = 0x0f

func packKind(epoch, kind byte) byte { return epoch<<4 | kind&kindMask }

func unpackKind(b byte) (epoch, kind byte) { return b >> 4, b & kindMask }

// Overhead — во сколько байт обходится один кадр поверх полезной нагрузки.
const Overhead = HeaderSize + tagSize

// rejectAfterMessages — потолок счётчика, после которого ключ обязан смениться.
// До переполнения nonce отсюда далеко, запас взят по образцу WireGuard.
const rejectAfterMessages = uint64(1) << 60

var (
	// ErrKeyExpired означает, что сессия исчерпала ресурс ключа и нужен реконнект.
	ErrKeyExpired = errors.New("noise: ключ сессии исчерпан, требуется новое рукопожатие")
	// ErrReplay — кадр с уже виденным или слишком старым счётчиком.
	ErrReplay = errors.New("noise: повтор или устаревший кадр")
	// ErrDecrypt — кадр не прошёл проверку подлинности.
	ErrDecrypt = errors.New("noise: кадр не расшифровался")
	// ErrWrongEpoch — кадр зашифрован поколением ключей, которого у нас нет.
	ErrWrongEpoch = errors.New("noise: неизвестное поколение ключей")
)

// Session шифрует и расшифровывает кадры одного поколения ключей.
// Методы Seal и Open безопасно вызывать из разных горутин.
type Session struct {
	epoch uint8
	send  cipher.AEAD
	recv  cipher.AEAD

	counter atomic.Uint64
	replay  replayWindow
}

// NewSession собирает сессию поколения epoch из пары направленных ключей.
func NewSession(sendKey, recvKey [32]byte, epoch uint8) (*Session, error) {
	if epoch >= MaxEpochs {
		return nil, fmt.Errorf("noise: номер эпохи %d вне диапазона", epoch)
	}
	send, err := chacha20poly1305.New(sendKey[:])
	if err != nil {
		return nil, fmt.Errorf("noise: ключ отправки: %w", err)
	}
	recv, err := chacha20poly1305.New(recvKey[:])
	if err != nil {
		return nil, fmt.Errorf("noise: ключ приёма: %w", err)
	}
	return &Session{epoch: epoch, send: send, recv: recv}, nil
}

// Epoch возвращает номер поколения ключей этой сессии.
func (s *Session) Epoch() uint8 { return s.epoch }

// Frames сообщает, сколько кадров уже зашифровано этим поколением.
func (s *Session) Frames() uint64 { return s.counter.Load() }

// Seal шифрует пакет и дописывает готовый кадр в dst.
// Кадр: [эпоха+тип:1][счётчик:8][шифротекст][тег:16], заголовок идёт в AD,
// поэтому подменить тип, эпоху или счётчик незаметно нельзя.
func (s *Session) Seal(dst []byte, kind byte, plaintext []byte) ([]byte, error) {
	counter := s.counter.Add(1) - 1
	if counter >= rejectAfterMessages {
		return nil, ErrKeyExpired
	}

	start := len(dst)
	dst = append(dst, packKind(s.epoch, kind))
	dst = binary.LittleEndian.AppendUint64(dst, counter)
	header := dst[start : start+HeaderSize]

	var nonce [chacha20poly1305.NonceSize]byte
	binary.LittleEndian.PutUint64(nonce[4:], counter)

	return s.send.Seal(dst, nonce[:], plaintext, header), nil
}

// Open проверяет и расшифровывает кадр, дописывая пакет в dst.
// Окно антиповтора сдвигается только после успешной аутентификации,
// поэтому подделанный кадр не может «съесть» валидный счётчик.
func (s *Session) Open(dst, frame []byte) (kind byte, out []byte, err error) {
	if len(frame) < Overhead {
		return 0, nil, fmt.Errorf("%w: кадр длиной %d байт", ErrDecrypt, len(frame))
	}

	header := frame[:HeaderSize]
	epoch, kind := unpackKind(header[0])
	if epoch != s.epoch {
		return 0, nil, fmt.Errorf("%w: кадр эпохи %d, сессия эпохи %d", ErrWrongEpoch, epoch, s.epoch)
	}
	counter := binary.LittleEndian.Uint64(header[1:])
	if counter >= rejectAfterMessages {
		return 0, nil, ErrKeyExpired
	}
	if !s.replay.mayAccept(counter) {
		return 0, nil, ErrReplay
	}

	var nonce [chacha20poly1305.NonceSize]byte
	binary.LittleEndian.PutUint64(nonce[4:], counter)

	out, err = s.recv.Open(dst, nonce[:], frame[HeaderSize:], header)
	if err != nil {
		return 0, nil, ErrDecrypt
	}
	if !s.replay.commit(counter) {
		return 0, nil, ErrReplay
	}
	return kind, out, nil
}

// windowSize — ширина окна антиповтора в кадрах. QUIC-датаграммы приходят
// по одному пути и переставляются в пределах единиц пакетов, 64 с запасом.
const windowSize = 64

// replayWindow — скользящее окно принятых счётчиков (RFC 6479, упрощённый вариант).
type replayWindow struct {
	mu     sync.Mutex
	last   uint64
	bitmap uint64
	seen   bool
}

// mayAccept — дешёвая проверка до расшифровки: заведомо старое отсекаем сразу.
func (w *replayWindow) mayAccept(counter uint64) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.acceptable(counter)
}

// commit отмечает счётчик как использованный. Возвращает false, если между
// проверкой и фиксацией этот же счётчик успела занять другая горутина.
func (w *replayWindow) commit(counter uint64) bool {
	w.mu.Lock()
	defer w.mu.Unlock()

	if !w.acceptable(counter) {
		return false
	}
	if !w.seen {
		w.seen = true
		w.last = counter
		w.bitmap = 1
		return true
	}

	switch {
	case counter > w.last:
		shift := counter - w.last
		if shift >= windowSize {
			w.bitmap = 0
		} else {
			w.bitmap <<= shift
		}
		w.bitmap |= 1
		w.last = counter
	default:
		w.bitmap |= uint64(1) << (w.last - counter)
	}
	return true
}

func (w *replayWindow) acceptable(counter uint64) bool {
	if !w.seen {
		return true
	}
	if counter > w.last {
		return true
	}
	if w.last-counter >= windowSize {
		return false
	}
	return w.bitmap&(uint64(1)<<(w.last-counter)) == 0
}
