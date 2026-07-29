//go:build !linux && !darwin

package device

import (
	"fmt"
	"runtime"
)

// OpenTUN на этой платформе устройство не создаёт.
//
// На Windows туннельный интерфейс даёт wintun, на Android - VpnService,
// на iOS - NEPacketTunnelProvider. Во всех этих случаях устройство создаёт
// приложение и передаёт его ядру через client.Options, поэтому встроенной
// реализации здесь нет.
//
// Заглушка нужна, чтобы ядро собиралось везде: получить понятный отказ
// в момент вызова лучше, чем ошибку компиляции при кросс-сборке.
func OpenTUN(string, int) (Device, error) {
	return nil, fmt.Errorf(
		"device: на %s туннельное устройство создаёт приложение - "+
			"передайте готовое через client.Options.Device (см. FromFD)", runtime.GOOS)
}
