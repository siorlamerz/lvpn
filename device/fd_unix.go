//go:build unix

package device

import (
	"fmt"

	"golang.org/x/sys/unix"
)

func dupFD(fd int) (int, error) {
	// Дубликат сразу с O_CLOEXEC: дескриптор туннеля не должен утекать
	// в дочерние процессы, которые приложение может запускать.
	duped, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return 0, fmt.Errorf("device: дублирование дескриптора %d: %w", fd, err)
	}
	return duped, nil
}

func setNonblock(fd int) error { return unix.SetNonblock(fd, true) }

func closeFD(fd int) { _ = unix.Close(fd) }
