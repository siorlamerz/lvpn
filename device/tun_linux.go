// Реализация Device поверх TUN-интерфейса Linux.
package device

import (
	"fmt"
	"os"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const cloneDevice = "/dev/net/tun"

// ifreq - структура запроса ioctl из <linux/if.h>.
// Первые 16 байт - имя интерфейса, дальше объединение, из которого нам
// нужны только флаги; остаток добивается до размера union.
type ifreq struct {
	Name  [unix.IFNAMSIZ]byte
	Flags uint16
	_     [22]byte
}

// tunDevice - открытый TUN-интерфейс Linux.
type tunDevice struct {
	file *os.File
	name string
	mtu  int
}

// OpenTUN создаёт (или подключается к) TUN-интерфейсу с указанным именем.
// Пустое имя означает, что ядро выберет свободное само (tun0, tun1, ...).
// Требуются права root либо CAP_NET_ADMIN.
func OpenTUN(name string, mtu int) (Device, error) {
	if len(name) >= unix.IFNAMSIZ {
		return nil, fmt.Errorf("tun: имя %q длиннее %d символов", name, unix.IFNAMSIZ-1)
	}

	fd, err := unix.Open(cloneDevice, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("tun: открытие %s: %w (модуль tun не загружен?)", cloneDevice, err)
	}

	var req ifreq
	copy(req.Name[:], name)
	// IFF_TUN - уровень L3 (голые IP-пакеты), IFF_NO_PI убирает 4-байтовый
	// префикс протокола, который нам не нужен: версию видно из самого пакета.
	req.Flags = unix.IFF_TUN | unix.IFF_NO_PI

	if _, _, errno := unix.Syscall(
		unix.SYS_IOCTL,
		uintptr(fd),
		uintptr(unix.TUNSETIFF),
		uintptr(unsafe.Pointer(&req)),
	); errno != 0 {
		unix.Close(fd)
		// Права нужны именно здесь: сам /dev/net/tun обычно открыт всем,
		// а вот создание интерфейса требует CAP_NET_ADMIN.
		if errno == unix.EPERM {
			return nil, fmt.Errorf("tun: создание интерфейса запрещено: нужен root или CAP_NET_ADMIN")
		}
		return nil, fmt.Errorf("tun: TUNSETIFF: %w", errno)
	}

	// Ядро могло подставить своё имя, забираем итоговое.
	actualName := unix.ByteSliceToString(req.Name[:])

	// Неблокирующий режим отдаёт файл под управление рантайма Go: чтение
	// паркует горутину вместо потока, а Close прерывает зависший Read.
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("tun: перевод в неблокирующий режим: %w", err)
	}

	dev := &tunDevice{
		file: os.NewFile(uintptr(fd), cloneDevice),
		name: actualName,
		mtu:  mtu,
	}
	return dev, nil
}

// Name возвращает фактическое имя интерфейса.
func (d *tunDevice) Name() string { return d.name }

// MTU возвращает MTU, с которым интерфейс был сконфигурирован.
func (d *tunDevice) MTU() int { return d.mtu }

// Read читает один IP-пакет. Буфер должен вмещать MTU целиком:
// пакет длиннее буфера ядро обрежет без предупреждения.
func (d *tunDevice) Read(p []byte) (int, error) { return d.file.Read(p) }

// Write отправляет один IP-пакет в стек ядра.
func (d *tunDevice) Write(p []byte) (int, error) { return d.file.Write(p) }

// SetReadDeadline прерывает зависшее чтение, не закрывая интерфейс.
// Клиенту это нужно, чтобы остановить цикл чтения на время переподключения
// и продолжить с тем же интерфейсом, сохранив адрес и маршруты.
func (d *tunDevice) SetReadDeadline(t time.Time) error { return d.file.SetReadDeadline(t) }

// Close закрывает интерфейс; ядро удалит его, когда закроется последний дескриптор.
func (d *tunDevice) Close() error { return d.file.Close() }
