//go:build unix

package device

import (
	"bytes"
	"errors"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// socketPair даёт пару связанных дескрипторов: один отдаём устройству,
// вторым играем роль «системы» по ту сторону туннеля. Так поведение
// FromFD проверяется без TUN и без прав root.
func socketPair(t *testing.T) (deviceSide, systemSide int) {
	t.Helper()

	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatalf("создание пары сокетов: %v", err)
	}
	t.Cleanup(func() {
		_ = unix.Close(fds[1])
	})
	return fds[0], fds[1]
}

func TestFromFDReadsAndWrites(t *testing.T) {
	devFD, sysFD := socketPair(t)

	dev, err := FromFD(devFD, "tun-test", 1400)
	if err != nil {
		t.Fatalf("FromFD: %v", err)
	}
	defer dev.Close()

	if dev.Name() != "tun-test" || dev.MTU() != 1400 {
		t.Fatalf("имя %q, MTU %d", dev.Name(), dev.MTU())
	}

	// Система → устройство.
	packet := []byte("пакет из системы")
	if _, err := unix.Write(sysFD, packet); err != nil {
		t.Fatalf("запись в сокет: %v", err)
	}
	buf := make([]byte, 1400)
	n, err := dev.Read(buf)
	if err != nil {
		t.Fatalf("чтение из устройства: %v", err)
	}
	if !bytes.Equal(buf[:n], packet) {
		t.Fatalf("прочитано %q", buf[:n])
	}

	// Устройство → система.
	reply := []byte("пакет в систему")
	if _, err := dev.Write(reply); err != nil {
		t.Fatalf("запись в устройство: %v", err)
	}
	got := make([]byte, 1400)
	n, err = unix.Read(sysFD, got)
	if err != nil {
		t.Fatalf("чтение из сокета: %v", err)
	}
	if !bytes.Equal(got[:n], reply) {
		t.Fatalf("получено %q", got[:n])
	}
}

func TestFromFDSurvivesClosingOriginal(t *testing.T) {
	devFD, sysFD := socketPair(t)

	dev, err := FromFD(devFD, "tun-test", 1400)
	if err != nil {
		t.Fatalf("FromFD: %v", err)
	}
	defer dev.Close()

	// Дескриптор дублируется, поэтому исходный вызывающая сторона вправе
	// закрыть сразу - на Android именно так и происходит.
	if err := unix.Close(devFD); err != nil {
		t.Fatalf("закрытие исходного дескриптора: %v", err)
	}

	if _, err := unix.Write(sysFD, []byte("после закрытия")); err != nil {
		t.Fatalf("запись в сокет: %v", err)
	}
	buf := make([]byte, 64)
	n, err := dev.Read(buf)
	if err != nil {
		t.Fatalf("устройство перестало читать: %v", err)
	}
	if string(buf[:n]) != "после закрытия" {
		t.Fatalf("прочитано %q", buf[:n])
	}
}

func TestFromFDReadDeadlineInterruptsRead(t *testing.T) {
	devFD, _ := socketPair(t)

	dev, err := FromFD(devFD, "tun-test", 1400)
	if err != nil {
		t.Fatalf("FromFD: %v", err)
	}
	defer dev.Close()

	// На дедлайн опирается переподключение клиента: он выбивает цикл
	// чтения, не закрывая устройство.
	if err := dev.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		if errors.Is(err, ErrDeadlineUnsupported) {
			t.Skip("платформа не поддерживает дедлайны чтения")
		}
		t.Fatalf("установка дедлайна: %v", err)
	}

	start := time.Now()
	if _, err := dev.Read(make([]byte, 64)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("чтение вернуло %v, ожидался просроченный дедлайн", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("чтение висело %s", elapsed)
	}

	// Сброс дедлайна должен вернуть устройство в рабочее состояние.
	if err := dev.SetReadDeadline(time.Time{}); err != nil {
		t.Fatalf("сброс дедлайна: %v", err)
	}
}

func TestFromFDRejectsBadInput(t *testing.T) {
	tests := map[string]struct {
		fd  int
		mtu int
	}{
		"отрицательный дескриптор": {-1, 1400},
		"нулевой MTU":              {0, 0},
		"отрицательный MTU":        {0, -1},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			if dev, err := FromFD(tc.fd, "tun", tc.mtu); err == nil {
				dev.Close()
				t.Fatal("некорректные параметры приняты")
			}
		})
	}
}

func TestFDDeviceSatisfiesInterface(t *testing.T) {
	// Проверка на этапе компиляции: реализация обязана оставаться
	// взаимозаменяемой для ядра.
	var _ Device = (*fdDevice)(nil)
}
