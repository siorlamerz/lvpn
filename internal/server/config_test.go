package server

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/siorlamerz/lvpn/noise"
)

func testConfig(t *testing.T) Config {
	t.Helper()

	serverPriv, _, err := noise.GenerateKey()
	if err != nil {
		t.Fatalf("генерация ключа: %v", err)
	}
	_, peerPub, err := noise.GenerateKey()
	if err != nil {
		t.Fatalf("генерация ключа пира: %v", err)
	}

	return Config{
		PrivateKey: serverPriv,
		Subnet:     netip.MustParsePrefix("10.9.0.0/24"),
		Peers:      []PeerConfig{{Name: "laptop", PublicKey: peerPub}},
	}
}

func TestNormalizeFillsDefaults(t *testing.T) {
	cfg := testConfig(t)
	if err := cfg.normalize(); err != nil {
		t.Fatalf("нормализация: %v", err)
	}

	if cfg.Listen != DefaultListen {
		t.Fatalf("listen %q", cfg.Listen)
	}
	if cfg.MTU != DefaultMTU {
		t.Fatalf("mtu %d", cfg.MTU)
	}
	if cfg.Address != netip.MustParseAddr("10.9.0.1") {
		t.Fatalf("адрес сервера %s, ожидался первый в подсети", cfg.Address)
	}
}

func TestNormalizeMasksSubnet(t *testing.T) {
	cfg := testConfig(t)
	cfg.Subnet = netip.MustParsePrefix("10.9.0.57/24")

	if err := cfg.normalize(); err != nil {
		t.Fatalf("нормализация: %v", err)
	}
	if cfg.Subnet.String() != "10.9.0.0/24" {
		t.Fatalf("подсеть %s не приведена к адресу сети", cfg.Subnet)
	}
}

func TestNormalizeRejectsBadConfigs(t *testing.T) {
	_, otherPub, _ := noise.GenerateKey()

	tests := map[string]struct {
		mutate func(*Config)
		want   string
	}{
		"без ключа": {
			mutate: func(c *Config) { c.PrivateKey = noise.PrivateKey{} },
			want:   "private_key",
		},
		"без подсети": {
			mutate: func(c *Config) { c.Subnet = netip.Prefix{} },
			want:   "подсеть",
		},
		"пустой список пиров допустим": {
			// Пиров можно добавить на работающем сервере через сокет
			// управления, поэтому пустая конфигурация больше не ошибка.
			mutate: func(c *Config) { c.Peers = nil },
			want:   "",
		},
		"неизвестная роль": {
			mutate: func(c *Config) { c.Peers[0].Role = "superuser" },
			want:   "неизвестная роль",
		},
		"пир без ключа": {
			mutate: func(c *Config) { c.Peers[0].PublicKey = noise.PublicKey{} },
			want:   "public_key",
		},
		"дубликат ключа пира": {
			mutate: func(c *Config) {
				c.Peers = append(c.Peers, PeerConfig{Name: "копия", PublicKey: c.Peers[0].PublicKey})
			},
			want: "дублирует",
		},
		"адрес пира вне подсети": {
			mutate: func(c *Config) { c.Peers[0].Address = netip.MustParseAddr("192.168.0.5") },
			want:   "вне подсети",
		},
		"адрес пира занят сервером": {
			mutate: func(c *Config) { c.Peers[0].Address = netip.MustParseAddr("10.9.0.1") },
			want:   "совпадает с адресом сервера",
		},
		"адрес сервера вне подсети": {
			mutate: func(c *Config) { c.Address = netip.MustParseAddr("192.168.0.1") },
			want:   "вне подсети",
		},
		"NAT без интерфейса": {
			mutate: func(c *Config) { c.SetupNAT = true },
			want:   "egress_interface",
		},
		"IPv6-подсеть": {
			mutate: func(c *Config) { c.Subnet = netip.MustParsePrefix("fd00::/64") },
			want:   "IPv4",
		},
		"чужой ключ ничего не ломает": {
			mutate: func(c *Config) {
				c.Peers = append(c.Peers, PeerConfig{Name: "второй", PublicKey: otherPub})
			},
			want: "",
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			cfg := testConfig(t)
			tc.mutate(&cfg)

			err := cfg.normalize()
			if tc.want == "" {
				if err != nil {
					t.Fatalf("конфиг отвергнут: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("некорректный конфиг принят")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ошибка %q не упоминает %q", err, tc.want)
			}
		})
	}
}
