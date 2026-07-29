package netconf

import (
	"net/netip"
	"testing"
)

func TestNoopDoesNothingAndSucceeds(t *testing.T) {
	// Пустая реализация подставляется там, где сеть настраивает система:
	// на Android и iOS. Она обязана молча соглашаться с любыми параметрами,
	// иначе ядро не поднимется на этих платформах.
	var c Configurator = Noop{}

	settings := Settings{
		Interface:  "tun0",
		Address:    netip.MustParsePrefix("10.9.0.10/24"),
		MTU:        1200,
		Routes:     []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		DNS:        []netip.Addr{netip.MustParseAddr("1.1.1.1")},
		FullTunnel: true,
		ServerIP:   netip.MustParseAddr("203.0.113.10"),
		BlockIPv6:  true,
	}

	if err := c.Apply(settings); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	// Повторное применение тоже должно проходить: клиент вызывает Apply
	// после каждого переподключения.
	if err := c.Apply(settings); err != nil {
		t.Fatalf("повторный Apply: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("повторный Close: %v", err)
	}
}

func TestNoopAcceptsEmptySettings(t *testing.T) {
	if err := (Noop{}).Apply(Settings{}); err != nil {
		t.Fatalf("пустые параметры отвергнуты: %v", err)
	}
}
