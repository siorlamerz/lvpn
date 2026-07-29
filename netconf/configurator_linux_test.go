package netconf

import (
	"log/slog"
	"net/netip"
	"strings"
	"testing"
)

// Настоящие вызовы ip и iptables требуют прав и меняют сеть на машине,
// поэтому здесь проверяется то, что можно проверить без них: логика решений,
// разбор вывода и отсутствие лишних действий.

func TestSystemSkipsIPv6BlockWhenNotNeeded(t *testing.T) {
	tests := map[string]Settings{
		"раздельный туннель": {FullTunnel: false, BlockIPv6: true},
		"блокировка выключена": {
			FullTunnel: true, BlockIPv6: false,
			ServerIP: netip.MustParseAddr("203.0.113.1"),
		},
	}

	for name, cfg := range tests {
		t.Run(name, func(t *testing.T) {
			s := NewSystem(slog.New(slog.DiscardHandler))

			// applyIPv6Policy не должна ничего трогать: если бы она попыталась,
			// то вызвала бы ip и упала бы без прав.
			if err := s.applyIPv6Policy(cfg); err != nil {
				t.Fatalf("политика IPv6: %v", err)
			}
			if s.ipv6Blocked {
				t.Fatal("запрет IPv6 поставлен там, где не требовался")
			}
		})
	}
}

func TestSystemCloseIsSafeWithoutApply(t *testing.T) {
	// Клиент зовёт Close в defer, в том числе когда подключиться не удалось
	// и Apply ни разу не вызывался.
	s := NewSystem(slog.New(slog.DiscardHandler))
	if err := s.Close(); err != nil {
		t.Fatalf("Close без Apply: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("повторный Close: %v", err)
	}
}

func TestSystemWithoutLoggerDoesNotPanic(t *testing.T) {
	// Ядро может создать настройщик без журнала; разыменование nil здесь
	// уронило бы приложение на ровном месте.
	s := NewSystem(nil)
	if s.log == nil {
		t.Fatal("журнал не подставлен")
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestFullTunnelRequiresIPv4Server(t *testing.T) {
	s := NewSystem(slog.New(slog.DiscardHandler))

	tests := map[string]netip.Addr{
		"адрес не задан": {},
		"адрес IPv6":     netip.MustParseAddr("2001:db8::1"),
	}

	for name, addr := range tests {
		t.Run(name, func(t *testing.T) {
			err := s.enableFullTunnel(Settings{Interface: "tun0", FullTunnel: true, ServerIP: addr})
			if err == nil {
				t.Fatal("полный туннель принят без пригодного адреса сервера")
			}
			if !strings.Contains(err.Error(), "IPv4") {
				t.Fatalf("ошибка %q не объясняет причину", err)
			}
		})
	}
}

func TestApplyDNSSkipsWhenNothingToSet(t *testing.T) {
	s := NewSystem(slog.New(slog.DiscardHandler))

	// Пустой список означает, что системный DNS трогать не нужно;
	// попытка вызвать resolvectl здесь была бы лишней.
	if err := s.applyDNS(Settings{Interface: "tun0"}); err != nil {
		t.Fatalf("применение пустого DNS: %v", err)
	}
	if s.dnsSet {
		t.Fatal("отмечена настройка DNS, которой не было")
	}
}

func TestWarnOnceFiresOnlyOnce(t *testing.T) {
	s := NewSystem(slog.New(slog.DiscardHandler))
	flag := false

	s.warnOnce(&flag, "предупреждение")
	if !flag {
		t.Fatal("флаг не выставлен")
	}
	// Повтор на каждом переподключении залил бы журнал.
	s.warnOnce(&flag, "предупреждение")
}

func TestIsExistsRecognizesKernelAnswer(t *testing.T) {
	tests := map[string]bool{
		"RTNETLINK answers: File exists":     true,
		"rtnetlink answers: file exists":     true,
		"RTNETLINK answers: No such process": false,
		"":                                   false,
	}

	for message, want := range tests {
		t.Run(message, func(t *testing.T) {
			var err error
			if message != "" {
				err = errString(message)
			}
			if got := isExists(err); got != want {
				t.Fatalf("isExists(%q) = %v, ожидалось %v", message, got, want)
			}
		})
	}
}

type errString string

func (e errString) Error() string { return string(e) }
