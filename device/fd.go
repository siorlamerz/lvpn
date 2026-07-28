package device

import (
	"errors"
	"fmt"
	"os"
	"time"
)

// ErrDeadlineUnsupported означает, что устройство не умеет прерывать чтение
// по дедлайну. Ядро в этом случае обходится закрытием устройства.
var ErrDeadlineUnsupported = errors.New("device: дедлайн чтения не поддерживается")

// fdDevice - устройство поверх готового файлового дескриптора.
type fdDevice struct {
	file *os.File
	name string
	mtu  int
	// pollable говорит, что дескриптор зарегистрирован в планировщике Go
	// и поддерживает дедлайны чтения.
	pollable bool
}

// FromFD берёт под управление уже открытый дескриптор туннельного устройства.
//
// Это основной способ встроить ядро в мобильное приложение. На Android
// дескриптор выдаёт VpnService.Builder.establish(), на iOS и macOS -
// NEPacketTunnelProvider; там же система сама настраивает адрес, маршруты
// и DNS, поэтому ядру остаётся только читать и писать пакеты.
//
// Дескриптор переходит во владение устройства: закрывать его отдельно
// не нужно, это сделает Close. Дубликат снимается сразу, поэтому исходный
// дескриптор вызывающая сторона может закрыть в любой момент.
func FromFD(fd int, name string, mtu int) (Device, error) {
	if fd < 0 {
		return nil, fmt.Errorf("device: некорректный дескриптор %d", fd)
	}
	if mtu <= 0 {
		return nil, fmt.Errorf("device: некорректный MTU %d", mtu)
	}

	duped, err := dupFD(fd)
	if err != nil {
		return nil, err
	}

	// Неблокирующий режим отдаёт дескриптор планировщику Go: чтение паркует
	// горутину вместо потока, а дедлайны начинают работать. Некоторые
	// платформы этого не позволяют - тогда работаем в блокирующем режиме,
	// а вместо дедлайнов ядро закроет устройство.
	pollable := setNonblock(duped) == nil

	file := os.NewFile(uintptr(duped), name)
	if file == nil {
		closeFD(duped)
		return nil, fmt.Errorf("device: дескриптор %d не удалось обернуть", fd)
	}

	return &fdDevice{file: file, name: name, mtu: mtu, pollable: pollable}, nil
}

func (d *fdDevice) Name() string { return d.name }
func (d *fdDevice) MTU() int     { return d.mtu }

func (d *fdDevice) Read(p []byte) (int, error)  { return d.file.Read(p) }
func (d *fdDevice) Write(p []byte) (int, error) { return d.file.Write(p) }

func (d *fdDevice) SetReadDeadline(t time.Time) error {
	if !d.pollable {
		return ErrDeadlineUnsupported
	}
	return d.file.SetReadDeadline(t)
}

func (d *fdDevice) Close() error { return d.file.Close() }
