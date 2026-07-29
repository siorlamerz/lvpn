//go:build unix

package mobile

import (
	"testing"

	"golang.org/x/sys/unix"
)

// openTestFD даёт дескриптор, годный на роль туннельного устройства.
// Настоящий TUN требует root, а пара сокетов ведёт себя достаточно похоже:
// её можно читать, писать и закрывать.
func openTestFD(t *testing.T) int {
	t.Helper()

	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatalf("создание пары сокетов: %v", err)
	}
	t.Cleanup(func() {
		_ = unix.Close(fds[0])
		_ = unix.Close(fds[1])
	})
	return fds[0]
}
