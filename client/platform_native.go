//go:build linux || darwin

package client

import (
	"log/slog"

	"github.com/siorlamerz/lvpn/device"
	"github.com/siorlamerz/lvpn/netconf"
)

// Платформенные значения по умолчанию для Linux и macOS: ядро само создаёт
// туннельный интерфейс и само настраивает адрес, маршруты и DNS.

func openDevice(name string, mtu int) (device.Device, error) {
	return device.OpenTUN(name, mtu)
}

func defaultConfigurator(log *slog.Logger) netconf.Configurator {
	return netconf.NewSystem(log)
}
