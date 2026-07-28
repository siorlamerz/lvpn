//go:build linux

package client

import (
	"log/slog"

	"github.com/statamirov/lvpn/device"
	"github.com/statamirov/lvpn/netconf"
)

// Платформенные значения по умолчанию для Linux: ядро само открывает TUN
// и само настраивает адрес, маршруты и DNS.

func openDevice(name string, mtu int) (device.Device, error) {
	return device.OpenTUN(name, mtu)
}

func defaultConfigurator(log *slog.Logger) netconf.Configurator {
	return netconf.NewSystem(log)
}
