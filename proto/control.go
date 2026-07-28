package proto

import (
	"fmt"
	"io"
)

// EphemeralSize - размер эфемерного публичного ключа X25519 в сообщениях ротации.
const EphemeralSize = 32

// Sealer - шифрующая сторона управляющего канала.
// Интерфейс держит proto независимым от пакета noise.
type Sealer interface {
	Seal(dst []byte, kind byte, plaintext []byte) ([]byte, error)
	Open(dst, frame []byte) (kind byte, out []byte, err error)
}

// ControlChannel - управляющий канал поверх надёжного потока QUIC.
//
// Сообщения дополнительно шифруются ключами сессии, хотя поток и так идёт
// внутри TLS. Причина в том, что сертификат сервера клиент не проверяет:
// посредник теоретически способен встать между сторонами и терминировать
// TLS. Ключи сессии он при этом вывести не может, так что шифрование
// управляющих сообщений закрывает ему единственную оставшуюся щель -
// подмену команд ротации.
//
// Канал рассчитан на одного читателя и одного писателя.
type ControlChannel struct {
	stream io.ReadWriter
	seal   Sealer
	// Буферы переиспользуются между сообщениями: канал малотрафичный,
	// но лишние аллокации на пути ротации ни к чему.
	sendBuf []byte
	recvBuf []byte
}

// NewControlChannel связывает поток и шифрующую сессию.
func NewControlChannel(stream io.ReadWriter, seal Sealer) *ControlChannel {
	return &ControlChannel{stream: stream, seal: seal}
}

// Send шифрует и отправляет управляющее сообщение.
func (c *ControlChannel) Send(kind byte, payload []byte) error {
	frame, err := c.seal.Seal(c.sendBuf[:0], kind, payload)
	if err != nil {
		return fmt.Errorf("proto: шифрование управляющего сообщения: %w", err)
	}
	c.sendBuf = frame[:0]

	return WriteFrame(c.stream, frame)
}

// Receive принимает и расшифровывает управляющее сообщение.
// Возвращаемая нагрузка действительна до следующего вызова.
func (c *ControlChannel) Receive() (kind byte, payload []byte, err error) {
	frame, err := ReadFrame(c.stream)
	if err != nil {
		return 0, nil, err
	}

	kind, payload, err = c.seal.Open(c.recvBuf[:0], frame)
	if err != nil {
		return 0, nil, fmt.Errorf("proto: управляющее сообщение отвергнуто: %w", err)
	}
	c.recvBuf = payload[:0]
	return kind, payload, nil
}

// EncodeRekey собирает тело сообщения ротации: номер поколения и эфемерный ключ.
func EncodeRekey(epoch uint8, ephemeral []byte) ([]byte, error) {
	if len(ephemeral) != EphemeralSize {
		return nil, fmt.Errorf("proto: эфемерный ключ длиной %d байт", len(ephemeral))
	}
	return append([]byte{epoch}, ephemeral...), nil
}

// DecodeRekey разбирает тело сообщения ротации.
func DecodeRekey(payload []byte) (epoch uint8, ephemeral []byte, err error) {
	if len(payload) != 1+EphemeralSize {
		return 0, nil, fmt.Errorf("proto: сообщение ротации длиной %d байт", len(payload))
	}
	return payload[0], payload[1:], nil
}

// EncodeRekeyDone собирает подтверждение переключения отправки.
func EncodeRekeyDone(epoch uint8) []byte { return []byte{epoch} }

// DecodeRekeyDone разбирает подтверждение переключения отправки.
func DecodeRekeyDone(payload []byte) (uint8, error) {
	if len(payload) != 1 {
		return 0, fmt.Errorf("proto: подтверждение ротации длиной %d байт", len(payload))
	}
	return payload[0], nil
}
