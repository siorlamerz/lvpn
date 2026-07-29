// Реализация Device поверх utun на macOS.
package device

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// utunControlName - имя управляющего устройства ядра, через которое
// создаются интерфейсы utun.
const utunControlName = "com.apple.net.utun_control"

// Константы macOS, которых нет в x/sys/unix. Значения взяты из заголовков
// системы: sys/kern_control.h и net/if_utun.h.
const (
	// sysprotoControl - протокол сокета AF_SYSTEM для управления ядром.
	sysprotoControl = 2
	// utunOptIfname - опция сокета, возвращающая имя созданного интерфейса.
	utunOptIfname = 2
)

// utunHeaderSize - размер префикса протокола, который macOS добавляет
// к каждому пакету.
//
// В отличие от Linux, где IFF_NO_PI убирает префикс, здесь отключить его
// нельзя: ядро всегда пишет и ждёт 4 байта с семейством адресов. Поэтому
// префикс приходится снимать при чтении и добавлять при записи.
const utunHeaderSize = 4

// Семейства адресов в префиксе utun, в сетевом порядке байт.
var (
	utunHeaderIPv4 = [utunHeaderSize]byte{0, 0, 0, unix.AF_INET}
	utunHeaderIPv6 = [utunHeaderSize]byte{0, 0, 0, unix.AF_INET6}
)

// utunDevice - интерфейс utun, открытый через сокет AF_SYSTEM.
type utunDevice struct {
	file *os.File
	name string
	mtu  int

	// Буферы под префикс протокола. Чтение и запись идут из разных горутин,
	// поэтому буфер у каждой операции свой.
	readBuf  []byte
	writeBuf []byte
}

// OpenTUN создаёт интерфейс utun.
//
// Имя может быть только вида utunN: ядро не даёт называть эти интерфейсы
// произвольно. Пустое имя означает, что номер выберет система. Требуются
// права root.
func OpenTUN(name string, mtu int) (Device, error) {
	unit, err := utunUnit(name)
	if err != nil {
		return nil, err
	}

	fd, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, sysprotoControl)
	if err != nil {
		return nil, fmt.Errorf("device: сокет AF_SYSTEM: %w (нужен root)", err)
	}

	info := &unix.CtlInfo{}
	copy(info.Name[:], utunControlName)
	if err := unix.IoctlCtlInfo(fd, info); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("device: поиск управляющего устройства utun: %w", err)
	}

	err = unix.Connect(fd, &unix.SockaddrCtl{ID: info.Id, Unit: unit})
	if err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("device: создание utun: %w (нужен root)", err)
	}

	// Имя спрашиваем у ядра: при пустом запросе номер выбрало оно само.
	actualName, err := unix.GetsockoptString(fd, sysprotoControl, utunOptIfname)
	if err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("device: имя интерфейса: %w", err)
	}

	// Неблокирующий режим отдаёт сокет планировщику Go: чтение паркует
	// горутину вместо потока, а Close прерывает зависшее чтение.
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("device: перевод в неблокирующий режим: %w", err)
	}

	return &utunDevice{
		file:     os.NewFile(uintptr(fd), actualName),
		name:     actualName,
		mtu:      mtu,
		readBuf:  make([]byte, mtu+utunHeaderSize),
		writeBuf: make([]byte, mtu+utunHeaderSize),
	}, nil
}

// utunUnit переводит имя интерфейса в номер, понятный ядру.
// Нумерация в ядре начинается с единицы, поэтому utun0 - это unit 1.
func utunUnit(name string) (uint32, error) {
	if name == "" {
		return 0, nil // ноль означает «выбери сам»
	}
	if !strings.HasPrefix(name, "utun") {
		return 0, fmt.Errorf("device: на macOS интерфейс называется utunN, получено %q", name)
	}

	n, err := strconv.Atoi(strings.TrimPrefix(name, "utun"))
	if err != nil || n < 0 {
		return 0, fmt.Errorf("device: некорректный номер интерфейса в %q", name)
	}
	return uint32(n + 1), nil
}

func (d *utunDevice) Name() string { return d.name }
func (d *utunDevice) MTU() int     { return d.mtu }

// Read снимает префикс протокола и отдаёт голый IP-пакет.
func (d *utunDevice) Read(p []byte) (int, error) {
	n, err := d.file.Read(d.readBuf)
	if err != nil {
		return 0, err
	}
	if n <= utunHeaderSize {
		// Пакет без содержимого: отдавать нечего, но и ошибкой это не является.
		return 0, nil
	}

	payload := n - utunHeaderSize
	if payload > len(p) {
		payload = len(p)
	}
	copy(p, d.readBuf[utunHeaderSize:utunHeaderSize+payload])
	return payload, nil
}

// Write добавляет префикс с семейством адресов и отправляет пакет ядру.
func (d *utunDevice) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	header := utunHeaderIPv4
	if p[0]>>4 == 6 {
		header = utunHeaderIPv6
	}

	if len(p)+utunHeaderSize > len(d.writeBuf) {
		d.writeBuf = make([]byte, len(p)+utunHeaderSize)
	}
	copy(d.writeBuf, header[:])
	copy(d.writeBuf[utunHeaderSize:], p)

	n, err := d.file.Write(d.writeBuf[:len(p)+utunHeaderSize])
	if err != nil {
		return 0, err
	}
	// Вызывающей стороне возвращаем длину её пакета, а не то, что ушло
	// в ядро вместе с префиксом.
	if n -= utunHeaderSize; n < 0 {
		n = 0
	}
	return n, nil
}

func (d *utunDevice) SetReadDeadline(t time.Time) error { return d.file.SetReadDeadline(t) }

func (d *utunDevice) Close() error { return d.file.Close() }
