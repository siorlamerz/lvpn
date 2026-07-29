//go:build !linux && !darwin

package client

import (
	"fmt"
	"log/slog"

	"github.com/siorlamerz/lvpn/device"
	"github.com/siorlamerz/lvpn/netconf"
)

// На платформах без встроенной поддержки устройство и настройку сети даёт
// приложение: на Android через VpnService, на iOS через
// NEPacketTunnelProvider, на Windows через wintun. Ядро туда переносится
// как есть, но создать устройство за приложение не может.

func openDevice(string, int) (device.Device, error) {
	return nil, fmt.Errorf(
		"client: на этой платформе устройство создаёт приложение - " +
			"передайте его через Options.Device (см. device.FromFD)")
}

// Настройку сети здесь тоже делает приложение или сама система.
func defaultConfigurator(*slog.Logger) netconf.Configurator { return netconf.Noop{} }
