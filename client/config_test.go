package client

import (
	"net/netip"
	"testing"
)

func TestServerNameDerivation(t *testing.T) {
	tests := map[string]struct {
		server string
		sni    string
		want   string
	}{
		"из доменного имени":     {"vpn.example.com:443", "", "vpn.example.com"},
		"явный sni важнее хоста": {"vpn.example.com:443", "cdn.example.net", "cdn.example.net"},
		"по IPv4 имени нет":      {"2.26.0.149:443", "", ""},
		"по IPv6 имени нет":      {"[fd00::1]:443", "", ""},
		"явный sni при IP":       {"2.26.0.149:443", "www.example.com", "www.example.com"},
		"адрес без порта":        {"vpn.example.com", "", ""},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			cfg := Config{Server: tc.server, SNI: tc.sni}
			if got := cfg.serverName(); got != tc.want {
				t.Fatalf("serverName() = %q, ожидалось %q", got, tc.want)
			}
		})
	}
}

func TestResolverSelection(t *testing.T) {
	pushed := []netip.Addr{netip.MustParseAddr("10.9.0.1")}
	own := []netip.Addr{netip.MustParseAddr("1.1.1.1")}

	tests := map[string]struct {
		cfg  Config
		want []netip.Addr
	}{
		"берём предложенные сервером": {Config{}, pushed},
		"свои важнее серверных":       {Config{DNS: own}, own},
		"keep_system_dns отключает":   {Config{KeepSystemDNS: true}, nil},
		"keep_system_dns важнее своих": {
			Config{DNS: own, KeepSystemDNS: true}, nil,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got := tc.cfg.resolvers(pushed)
			if len(got) != len(tc.want) {
				t.Fatalf("resolvers() = %v, ожидалось %v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("resolvers() = %v, ожидалось %v", got, tc.want)
				}
			}
		})
	}
}

func TestValidateRejectsIncompleteConfig(t *testing.T) {
	full := Config{
		Server:     "vpn.example.com:443",
		ServerKey:  [32]byte{1},
		PrivateKey: [32]byte{2},
	}
	if err := full.validate(); err != nil {
		t.Fatalf("корректный конфиг отвергнут: %v", err)
	}

	tests := map[string]func(*Config){
		"без адреса сервера": func(c *Config) { c.Server = "" },
		"без ключа сервера":  func(c *Config) { c.ServerKey = [32]byte{} },
		"без своего ключа":   func(c *Config) { c.PrivateKey = [32]byte{} },
	}

	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			cfg := full
			mutate(&cfg)
			if err := cfg.validate(); err == nil {
				t.Fatal("неполный конфиг принят")
			}
		})
	}
}
