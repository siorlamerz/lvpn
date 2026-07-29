//go:build !linux

package netconf

import (
	"fmt"
	"net/netip"
	"runtime"
)

// Серверная часть работает только на Linux: маршрутизация между клиентами,
// ip_forward и NAT слишком плотно завязаны на его ядро. Заглушки нужны,
// чтобы модуль собирался на любой платформе - иначе разработчик на macOS
// получал бы невнятную ошибку компиляции вместо понятного отказа.

func unsupported(what string) error {
	return fmt.Errorf("netconf: %s поддерживается только на Linux, текущая система %s", what, runtime.GOOS)
}

// Configure настраивает адрес и MTU интерфейса.
func Configure(string, netip.Prefix, int) error {
	return unsupported("настройка интерфейса сервера")
}

// EnableForwarding включает маршрутизацию между интерфейсами.
func EnableForwarding() error {
	return unsupported("маршрутизация между интерфейсами")
}

// EnableNAT настраивает выпуск клиентов туннеля во внешнюю сеть.
func EnableNAT(netip.Prefix, string, string) error { return unsupported("NAT") }

// DisableNAT снимает правила, добавленные EnableNAT.
func DisableNAT(netip.Prefix, string, string) error { return unsupported("NAT") }
