package noise

import (
	"bytes"
	"errors"
	"testing"
)

func TestSessionRejectsReplay(t *testing.T) {
	client, server := handshakePair(t)

	frame, err := client.Seal(nil, FrameData, []byte("пакет"))
	if err != nil {
		t.Fatalf("шифрование: %v", err)
	}

	if _, _, err := server.Open(nil, frame); err != nil {
		t.Fatalf("первый приём: %v", err)
	}
	// Тот же кадр повторно - классическая атака воспроизведением.
	if _, _, err := server.Open(nil, frame); !errors.Is(err, ErrReplay) {
		t.Fatalf("повтор принят, ошибка: %v", err)
	}
}

func TestSessionAcceptsReorderingWithinWindow(t *testing.T) {
	client, server := handshakePair(t)

	// Копим кадры, затем скармливаем их в обратном порядке: датаграммы
	// вполне могут прийти переставленными, и это не должно ломать сессию.
	const count = 16
	frames := make([][]byte, count)
	for i := range frames {
		frame, err := client.Seal(nil, FrameData, []byte{byte(i)})
		if err != nil {
			t.Fatalf("шифрование %d: %v", i, err)
		}
		frames[i] = frame
	}

	for i := count - 1; i >= 0; i-- {
		_, got, err := server.Open(nil, frames[i])
		if err != nil {
			t.Fatalf("кадр %d отвергнут: %v", i, err)
		}
		if !bytes.Equal(got, []byte{byte(i)}) {
			t.Fatalf("кадр %d расшифрован как %q", i, got)
		}
	}
}

func TestSessionRejectsFramesOlderThanWindow(t *testing.T) {
	client, server := handshakePair(t)

	oldFrame, err := client.Seal(nil, FrameData, []byte("старый"))
	if err != nil {
		t.Fatalf("шифрование: %v", err)
	}

	// Уводим счётчик далеко вперёд, чтобы окно ушло за пределы старого кадра.
	for i := 0; i < windowSize+1; i++ {
		frame, err := client.Seal(nil, FrameData, []byte("новый"))
		if err != nil {
			t.Fatalf("шифрование %d: %v", i, err)
		}
		if _, _, err := server.Open(nil, frame); err != nil {
			t.Fatalf("кадр %d отвергнут: %v", i, err)
		}
	}

	if _, _, err := server.Open(nil, oldFrame); !errors.Is(err, ErrReplay) {
		t.Fatalf("устаревший кадр принят, ошибка: %v", err)
	}
}

func TestSessionRejectsTamperedFrame(t *testing.T) {
	client, server := handshakePair(t)

	tests := map[string]int{
		"тип кадра":  0,
		"счётчик":    1,
		"шифротекст": HeaderSize + 1,
	}

	for name, offset := range tests {
		t.Run(name, func(t *testing.T) {
			frame, err := client.Seal(nil, FrameData, []byte("достаточно длинный пакет"))
			if err != nil {
				t.Fatalf("шифрование: %v", err)
			}
			frame[offset] ^= 0x01

			if _, _, err := server.Open(nil, frame); err == nil {
				t.Fatal("испорченный кадр прошёл проверку")
			}
		})
	}
}

func TestSessionRejectsForeignSession(t *testing.T) {
	client, _ := handshakePair(t)
	_, otherServer := handshakePair(t)

	frame, err := client.Seal(nil, FrameData, []byte("пакет"))
	if err != nil {
		t.Fatalf("шифрование: %v", err)
	}
	if _, _, err := otherServer.Open(nil, frame); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("кадр чужой сессии принят, ошибка: %v", err)
	}
}

func TestSessionRejectsShortFrame(t *testing.T) {
	_, server := handshakePair(t)

	if _, _, err := server.Open(nil, make([]byte, Overhead-1)); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("короткий кадр принят, ошибка: %v", err)
	}
}

func TestSealAppendsToProvidedBuffer(t *testing.T) {
	client, server := handshakePair(t)

	// Дата-плейн переиспользует буфер: Seal обязан дописывать в него,
	// не выделяя новый, иначе оптимизация не работает.
	buf := make([]byte, 0, 1500)
	packet := []byte("пакет")

	frame, err := client.Seal(buf, FrameData, packet)
	if err != nil {
		t.Fatalf("шифрование: %v", err)
	}
	if len(frame) != len(packet)+Overhead {
		t.Fatalf("длина кадра %d, ожидалась %d", len(frame), len(packet)+Overhead)
	}
	if &frame[0] != &buf[:1][0] {
		t.Fatal("Seal выделил новый буфер вместо переданного")
	}

	if _, _, err := server.Open(nil, frame); err != nil {
		t.Fatalf("расшифровка: %v", err)
	}
}
