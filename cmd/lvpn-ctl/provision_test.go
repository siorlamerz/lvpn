package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/statamirov/lvpn/internal/adminapi"
	"github.com/statamirov/lvpn/noise"
)

// fakeServer подменяет обмен с сервером, чтобы проверить сборку конфигурации
// без поднятия сети.
func fakeServer(t *testing.T, status *adminapi.StatusView) (sender, *adminapi.PeerSpec) {
	t.Helper()

	var received adminapi.PeerSpec
	send := func(req adminapi.Request) (adminapi.Response, error) {
		switch req.Command {
		case adminapi.CmdStatus:
			return adminapi.Response{OK: true, Status: status}, nil
		case adminapi.CmdPeerAdd:
			received = *req.Peer
			return adminapi.Response{
				OK:    true,
				Peers: []adminapi.PeerView{{PublicKey: req.Peer.PublicKey}},
			}, nil
		default:
			return adminapi.Errorf("неожиданная команда %s", req.Command), nil
		}
	}
	return send, &received
}

func defaultStatus() *adminapi.StatusView {
	return &adminapi.StatusView{
		PublicKey:     "dGVzdC1zZXJ2ZXIta2V5LWZvci11bml0LXRlc3RzMDA=",
		Listen:        ":443",
		TLSServerName: "vpn.example.com",
		Subnet:        "10.9.0.0/24",
	}
}

func readConfig(t *testing.T, path string) clientConfig {
	t.Helper()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("чтение конфигурации: %v", err)
	}
	var cfg clientConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("разбор конфигурации: %v", err)
	}
	return cfg
}

func TestProvisionWritesUsableConfig(t *testing.T) {
	send, received := fakeServer(t, defaultStatus())
	out := filepath.Join(t.TempDir(), "phone.json")

	err := provision(send, provisionRequest{
		name:       "phone",
		endpoint:   "1.2.3.4:443",
		fullTunnel: true,
		output:     out,
	})
	if err != nil {
		t.Fatalf("выдача конфигурации: %v", err)
	}

	cfg := readConfig(t, out)

	if cfg.Server != "1.2.3.4:443" {
		t.Fatalf("адрес сервера %q", cfg.Server)
	}
	if cfg.ServerKey != defaultStatus().PublicKey {
		t.Fatalf("ключ сервера %q", cfg.ServerKey)
	}
	if !cfg.FullTunnel {
		t.Fatal("полный туннель не попал в конфигурацию")
	}

	// Приватный ключ обязан быть рабочим, а его публичная часть - совпадать
	// с тем, что ушло на сервер. Иначе выданный конфиг не подключится.
	priv, err := noise.ParsePrivateKey(cfg.PrivateKey)
	if err != nil {
		t.Fatalf("приватный ключ не разобрался: %v", err)
	}
	pub, err := priv.Public()
	if err != nil {
		t.Fatalf("вывод публичного ключа: %v", err)
	}
	if pub.String() != received.PublicKey {
		t.Fatalf("на сервер ушёл ключ %q, а в конфигурации ключ от %q",
			received.PublicKey, pub)
	}
}

func TestProvisionFileIsNotWorldReadable(t *testing.T) {
	send, _ := fakeServer(t, defaultStatus())
	out := filepath.Join(t.TempDir(), "phone.json")

	if err := provision(send, provisionRequest{endpoint: "1.2.3.4:443", output: out}); err != nil {
		t.Fatalf("выдача конфигурации: %v", err)
	}

	info, err := os.Stat(out)
	if err != nil {
		t.Fatalf("состояние файла: %v", err)
	}
	// В файле приватный ключ: он не должен быть доступен на чтение всем.
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("права %o, ожидались 600", perm)
	}
}

func TestProvisionSNIRules(t *testing.T) {
	tests := map[string]struct {
		endpoint string
		sni      string
		want     string
	}{
		"по IP берётся из настроек сервера": {"1.2.3.4:443", "", "vpn.example.com"},
		"по IP явное значение важнее":       {"1.2.3.4:443", "apple.com", "apple.com"},
		// По доменному имени клиент выведет SNI из адреса сам, и хранить
		// его в конфигурации незачем.
		"по имени поле не нужно": {"vpn.example.com:443", "", ""},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			send, _ := fakeServer(t, defaultStatus())
			out := filepath.Join(t.TempDir(), "c.json")

			err := provision(send, provisionRequest{
				endpoint: tc.endpoint, sni: tc.sni, output: out,
			})
			if err != nil {
				t.Fatalf("выдача конфигурации: %v", err)
			}
			if got := readConfig(t, out).SNI; got != tc.want {
				t.Fatalf("sni = %q, ожидалось %q", got, tc.want)
			}
		})
	}
}

func TestProvisionPassesLimitsToServer(t *testing.T) {
	send, received := fakeServer(t, defaultStatus())
	out := filepath.Join(t.TempDir(), "c.json")

	err := provision(send, provisionRequest{
		name:       "gost",
		endpoint:   "1.2.3.4:443",
		address:    "10.9.0.50",
		expiresAt:  "2026-12-31T23:59:59Z",
		quotaBytes: 100 << 30,
		output:     out,
	})
	if err != nil {
		t.Fatalf("выдача конфигурации: %v", err)
	}

	if received.Name != "gost" || received.Address != "10.9.0.50" {
		t.Fatalf("на сервер ушло %+v", received)
	}
	if received.ExpiresAt != "2026-12-31T23:59:59Z" || received.QuotaBytes != 100<<30 {
		t.Fatalf("лимиты не доехали: %+v", received)
	}
}

func TestResolveEndpoint(t *testing.T) {
	tests := map[string]struct {
		given, listen, want string
		wantErr             string
	}{
		"адрес с портом":      {"1.2.3.4:8443", ":443", "1.2.3.4:8443", ""},
		"порт из настроек":    {"vpn.example.com", ":443", "vpn.example.com:443", ""},
		"порт с адресом":      {"vpn.example.com", "0.0.0.0:51820", "vpn.example.com:51820", ""},
		"пустой адрес":        {"", ":443", "", "не указан -endpoint"},
		"порт неоткуда взять": {"vpn.example.com", "", "", "не указан порт"},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got, err := resolveEndpoint(tc.given, tc.listen)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("ошибка не возникла, получено %q", got)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("ошибка %q не упоминает %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("resolveEndpoint: %v", err)
			}
			if got != tc.want {
				t.Fatalf("получено %q, ожидалось %q", got, tc.want)
			}
		})
	}
}

func TestParseProvisionRequiresEndpoint(t *testing.T) {
	if _, err := parseProvision([]string{"-name", "phone"}); err == nil {
		t.Fatal("команда без -endpoint принята")
	}
}
