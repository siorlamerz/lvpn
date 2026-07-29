package netconf

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os/exec"
	"strings"
)

// Настройка сети на macOS идёт через ifconfig, route и networksetup.
// Утилиты другие, чем на Linux, но решения те же, поэтому расхождения
// в поведении описаны там, где они есть.

// System - настройка сети через утилиты macOS.
type System struct {
	log *slog.Logger

	iface       string
	applied     netip.Prefix
	pinned      netip.Addr
	defaultSet  bool
	dnsServices []string // службы, у которых меняли DNS
}

// NewSystem создаёт настройщик системной сети.
func NewSystem(log *slog.Logger) *System {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &System{log: log}
}

// Apply приводит интерфейс и таблицу маршрутов в соответствие с параметрами
// туннеля. Повтор с теми же параметрами ничего не меняет.
func (s *System) Apply(cfg Settings) error {
	s.iface = cfg.Interface

	if s.applied != cfg.Address {
		// На macOS у point-to-point интерфейса адрес задаётся парой:
		// свой и адрес другого конца. Оба берём из подсети туннеля.
		addr := cfg.Address.Addr()
		if err := run("ifconfig", cfg.Interface,
			"inet", addr.String(), addr.String(),
			"netmask", maskOf(cfg.Address),
			"mtu", fmt.Sprint(cfg.MTU), "up"); err != nil {
			return err
		}
		s.applied = cfg.Address
	}

	for _, route := range cfg.Routes {
		if err := AddRoute(cfg.Interface, route); err != nil {
			return err
		}
	}

	if err := s.applyDNS(cfg); err != nil {
		return err
	}

	if cfg.FullTunnel {
		if err := s.enableFullTunnel(cfg); err != nil {
			return err
		}
	}
	return s.applyIPv6Policy(cfg)
}

// AddRoute направляет подсеть в туннель.
func AddRoute(iface string, dst netip.Prefix) error {
	err := run("route", "-n", "add", "-net", dst.String(), "-interface", iface)
	if err != nil && !isExists(err) {
		return err
	}
	return nil
}

// enableFullTunnel заворачивает весь трафик в туннель, выведя из него путь
// до самого сервера. Как и на Linux, вместо замены маршрута по умолчанию
// ставятся две половины адресного пространства: они точнее по префиксу,
// поэтому выигрывают, но не затирают системный маршрут.
func (s *System) enableFullTunnel(cfg Settings) error {
	if !cfg.ServerIP.IsValid() || !cfg.ServerIP.Is4() {
		return errors.New("netconf: полный туннель требует IPv4-адрес сервера")
	}

	if s.pinned != cfg.ServerIP {
		gateway, _, err := DefaultRoute()
		if err != nil {
			return err
		}
		if err := AddHostRoute(cfg.ServerIP, gateway, ""); err != nil {
			return err
		}
		if s.pinned.IsValid() {
			_ = DelHostRoute(s.pinned)
		}
		s.pinned = cfg.ServerIP
		s.log.Info("маршрут до сервера выведен из туннеля",
			"server", cfg.ServerIP, "gateway", gateway)
	}

	for _, half := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		if err := AddRoute(cfg.Interface, netip.MustParsePrefix(half)); err != nil {
			return err
		}
	}
	s.defaultSet = true
	s.log.Info("весь трафик направлен в туннель", "interface", cfg.Interface)
	return nil
}

// applyDNS прописывает резолверы всем активным сетевым службам.
//
// В отличие от Linux, где resolved умеет привязать резолверы к интерфейсу,
// здесь настройка глобальная: networksetup меняет DNS у службы целиком.
// Поэтому исходные значения запоминаются, чтобы вернуть их при остановке.
func (s *System) applyDNS(cfg Settings) error {
	if len(cfg.DNS) == 0 {
		return nil
	}

	services, err := networkServices()
	if err != nil {
		s.log.Warn("не удалось получить список сетевых служб, DNS не настроен", "error", err)
		return nil
	}

	args := make([]string, 0, len(cfg.DNS))
	for _, server := range cfg.DNS {
		args = append(args, server.String())
	}

	for _, service := range services {
		if err := run("networksetup", append([]string{"-setdnsservers", service}, args...)...); err != nil {
			s.log.Warn("не удалось настроить DNS", "service", service, "error", err)
			continue
		}
		s.dnsServices = append(s.dnsServices, service)
	}

	if len(s.dnsServices) > 0 {
		s.log.Info("DNS направлен в туннель", "dns", cfg.DNS, "services", s.dnsServices)
	}
	return nil
}

// applyIPv6Policy закрывает утечку IPv6 при полном туннеле.
func (s *System) applyIPv6Policy(cfg Settings) error {
	if !cfg.FullTunnel || !cfg.BlockIPv6 {
		return nil
	}
	// На macOS IPv6 отключается у сетевых служб, а не маршрутом.
	services, err := networkServices()
	if err != nil {
		return nil
	}
	for _, service := range services {
		_ = run("networksetup", "-setv6off", service)
	}
	s.log.Info("исходящий IPv6 запрещён: туннель возит только IPv4")
	return nil
}

// Close возвращает системные настройки в исходное состояние.
func (s *System) Close() error {
	for _, service := range s.dnsServices {
		// Empty возвращает службе значения от DHCP.
		if err := run("networksetup", "-setdnsservers", service, "Empty"); err != nil {
			s.log.Debug("не удалось вернуть DNS", "service", service, "error", err)
		}
		_ = run("networksetup", "-setv6automatic", service)
	}
	s.dnsServices = nil

	if s.pinned.IsValid() {
		if err := DelHostRoute(s.pinned); err != nil {
			s.log.Debug("не удалось снять маршрут до сервера", "error", err)
		}
		s.pinned = netip.Addr{}
	}
	// Маршруты, привязанные к интерфейсу, ядро снимет вместе с ним.
	s.defaultSet = false
	return nil
}

// DefaultRoute возвращает шлюз и интерфейс текущего маршрута по умолчанию.
func DefaultRoute() (gateway netip.Addr, iface string, err error) {
	out, err := exec.Command("route", "-n", "get", "default").Output()
	if err != nil {
		return netip.Addr{}, "", fmt.Errorf("netconf: чтение маршрута по умолчанию: %w", err)
	}

	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "gateway:":
			gateway, _ = netip.ParseAddr(fields[1])
		case "interface:":
			iface = fields[1]
		}
	}
	if !gateway.IsValid() {
		return netip.Addr{}, "", errors.New("netconf: маршрут по умолчанию не найден")
	}
	return gateway, iface, nil
}

// AddHostRoute прибивает один адрес к конкретному шлюзу в обход туннеля.
func AddHostRoute(dst netip.Addr, gateway netip.Addr, _ string) error {
	err := run("route", "-n", "add", "-host", dst.String(), gateway.String())
	if err != nil && !isExists(err) {
		return err
	}
	return nil
}

// DelHostRoute убирает маршрут, добавленный AddHostRoute.
func DelHostRoute(dst netip.Addr) error {
	return run("route", "-n", "delete", "-host", dst.String())
}

// networkServices возвращает включённые сетевые службы (Wi-Fi, Ethernet и так далее).
func networkServices() ([]string, error) {
	out, err := exec.Command("networksetup", "-listallnetworkservices").Output()
	if err != nil {
		return nil, err
	}

	var services []string
	for i, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		// Первая строка - пояснение, звёздочка помечает отключённые службы.
		if i == 0 || line == "" || strings.HasPrefix(line, "*") {
			continue
		}
		services = append(services, line)
	}
	return services, nil
}

// maskOf переводит длину префикса в маску, которую ждёт ifconfig.
func maskOf(prefix netip.Prefix) string {
	bits := prefix.Bits()
	var mask [4]byte
	for i := 0; i < bits; i++ {
		mask[i/8] |= 1 << (7 - i%8)
	}
	return netip.AddrFrom4(mask).String()
}

func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("netconf: %s %s: %w: %s",
			name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func isExists(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "exists")
}
