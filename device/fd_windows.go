//go:build windows

package device

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// На Windows туннельные устройства дескрипторами не раздают: там работают
// через wintun. Реализация оставлена ради единообразия сборки - если
// приложение всё же передаёт хэндл, он будет продублирован корректно.

func dupFD(fd int) (int, error) {
	process := windows.CurrentProcess()

	var duped windows.Handle
	err := windows.DuplicateHandle(
		process, windows.Handle(fd),
		process, &duped,
		0, false, windows.DUPLICATE_SAME_ACCESS,
	)
	if err != nil {
		return 0, fmt.Errorf("device: дублирование дескриптора %d: %w", fd, err)
	}
	return int(duped), nil
}

// setNonblock возвращает ошибку: планировщик Go не берёт такие хэндлы
// под управление, поэтому дедлайны чтения работать не будут.
func setNonblock(int) error {
	return fmt.Errorf("device: неблокирующий режим недоступен на Windows")
}

func closeFD(fd int) { _ = windows.CloseHandle(windows.Handle(fd)) }
