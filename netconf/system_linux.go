package netconf

import (
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
)

// Настройка адресов и маршрутов идёт через утилиту ip, а не через сырой
// netlink: это несколько десятков строк вместо нескольких сотен, а вся
// работа с ядром остаётся в одном месте, если позже захочется переписать.

// Configure вешает адрес на интерфейс, выставляет MTU и поднимает его.
func Configure(name string, addr netip.Prefix, mtu int) error {
	if err := run("ip", "link", "set", "dev", name, "mtu", fmt.Sprint(mtu)); err != nil {
		return err
	}
	// Адрес мог остаться с прошлого запуска, поэтому «уже существует» не ошибка.
	if err := run("ip", "addr", "add", addr.String(), "dev", name); err != nil && !isExists(err) {
		return err
	}
	return run("ip", "link", "set", "dev", name, "up")
}

// FlushAddresses снимает с интерфейса все адреса. Нужно при переподключении,
// когда сервер выдал другой виртуальный адрес: старый иначе останется висеть.
func FlushAddresses(name string) error {
	return run("ip", "addr", "flush", "dev", name)
}

// AddRoute направляет подсеть в туннель.
func AddRoute(name string, dst netip.Prefix) error {
	if err := run("ip", "route", "add", dst.String(), "dev", name); err != nil && !isExists(err) {
		return err
	}
	return nil
}

// AddHostRoute прибивает один адрес к конкретному шлюзу в обход туннеля.
// Без этого маршрута полный туннель заворачивает в себя трафик до самого
// сервера и связь рвётся на первом же пакете.
func AddHostRoute(dst netip.Addr, gateway netip.Addr, iface string) error {
	args := []string{"route", "add", dst.String() + "/32", "via", gateway.String()}
	if iface != "" {
		args = append(args, "dev", iface)
	}
	if err := run("ip", args...); err != nil && !isExists(err) {
		return err
	}
	return nil
}

// DelHostRoute убирает маршрут, добавленный AddHostRoute.
func DelHostRoute(dst netip.Addr) error {
	return run("ip", "route", "del", dst.String()+"/32")
}

// DefaultRoute возвращает шлюз и интерфейс текущего маршрута по умолчанию.
func DefaultRoute() (gateway netip.Addr, iface string, err error) {
	out, err := exec.Command("ip", "route", "show", "default").Output()
	if err != nil {
		return netip.Addr{}, "", fmt.Errorf("tun: чтение маршрута по умолчанию: %w", err)
	}

	// Формат: "default via 192.168.1.1 dev eth0 proto dhcp metric 100"
	fields := strings.Fields(string(out))
	for i, f := range fields {
		switch f {
		case "via":
			if i+1 < len(fields) {
				gateway, _ = netip.ParseAddr(fields[i+1])
			}
		case "dev":
			if i+1 < len(fields) {
				iface = fields[i+1]
			}
		}
	}
	if !gateway.IsValid() {
		return netip.Addr{}, "", fmt.Errorf("tun: маршрут по умолчанию не найден")
	}
	return gateway, iface, nil
}

// SetDefaultViaTunnel заворачивает весь IPv4-трафик в интерфейс.
// Вместо замены 0.0.0.0/0 добавляются две половины адресного пространства:
// они точнее по префиксу, поэтому выигрывают у системного маршрута по
// умолчанию, но не затирают его - откат сводится к удалению двух записей.
func SetDefaultViaTunnel(name string) error {
	for _, half := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		prefix := netip.MustParsePrefix(half)
		if err := AddRoute(name, prefix); err != nil {
			return err
		}
	}
	return nil
}

// ErrNoResolved означает, что systemd-resolved недоступен и настроить DNS
// штатным способом нельзя.
var ErrNoResolved = errors.New("tun: systemd-resolved недоступен")

// SetDNS привязывает резолверы к интерфейсу через systemd-resolved.
//
// Правка /etc/resolv.conf руками намеренно не делается: под systemd-resolved
// или NetworkManager файл перезаписывается ими же, и результат непредсказуем.
// Маршрутный домен "~." заставляет resolved отправлять в туннель все запросы,
// а не только по доменам интерфейса - без него утечка DNS остаётся.
func SetDNS(iface string, servers []netip.Addr) error {
	if len(servers) == 0 {
		return nil
	}
	if _, err := exec.LookPath("resolvectl"); err != nil {
		return ErrNoResolved
	}

	args := []string{"dns", iface}
	for _, s := range servers {
		args = append(args, s.String())
	}
	if err := run("resolvectl", args...); err != nil {
		return err
	}
	return run("resolvectl", "domain", iface, "~.")
}

// RevertDNS возвращает настройки DNS интерфейса в исходное состояние.
func RevertDNS(iface string) error {
	if _, err := exec.LookPath("resolvectl"); err != nil {
		return ErrNoResolved
	}
	return run("resolvectl", "revert", iface)
}

// EnableForwarding включает маршрутизацию IPv4 между интерфейсами.
func EnableForwarding() error {
	return run("sysctl", "-w", "net.ipv4.ip_forward=1")
}

// iptablesRule - правило в виде таблицы, цепочки и остальных аргументов.
type iptablesRule struct {
	table string
	chain string
	args  []string
}

// natRules описывает всё, что нужно серверу для выпуска клиентов наружу.
//
// Одного MASQUERADE недостаточно. Docker выставляет политику цепочки FORWARD
// в DROP, и без явных разрешений транзитный трафик туннеля молча пропадает:
// связь внутри туннеля работает, а интернет - нет. Правила добавляются в
// конец FORWARD, чтобы не влезать перед DOCKER-USER.
func natRules(subnet netip.Prefix, tunIface, egressIface string) []iptablesRule {
	return []iptablesRule{
		{"nat", "POSTROUTING", []string{
			"-s", subnet.String(), "-o", egressIface, "-j", "MASQUERADE",
		}},
		{"filter", "FORWARD", []string{
			"-i", tunIface, "-o", egressIface, "-s", subnet.String(), "-j", "ACCEPT",
		}},
		// Обратный трафик пускаем только для уже установленных соединений:
		// снаружи по своей инициативе в туннель попасть нельзя.
		{"filter", "FORWARD", []string{
			"-i", egressIface, "-o", tunIface, "-d", subnet.String(),
			"-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT",
		}},
	}
}

// EnableNAT настраивает выпуск клиентов туннеля во внешнюю сеть.
func EnableNAT(subnet netip.Prefix, tunIface, egressIface string) error {
	for _, rule := range natRules(subnet, tunIface, egressIface) {
		// Проверка -C защищает от дублей, если прошлый запуск не убрался.
		check := append([]string{"-t", rule.table, "-C", rule.chain}, rule.args...)
		if err := run("iptables", check...); err == nil {
			continue
		}
		add := append([]string{"-t", rule.table, "-A", rule.chain}, rule.args...)
		if err := run("iptables", add...); err != nil {
			return err
		}
	}
	return nil
}

// DisableNAT снимает правила, добавленные EnableNAT.
// Ошибка на одном правиле не мешает убрать остальные: подчистить надо всё.
func DisableNAT(subnet netip.Prefix, tunIface, egressIface string) error {
	var firstErr error
	for _, rule := range natRules(subnet, tunIface, egressIface) {
		del := append([]string{"-t", rule.table, "-D", rule.chain}, rule.args...)
		if err := run("iptables", del...); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("tun: %s %s: %w: %s",
			name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func isExists(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "exists")
}

// ipv6BlockMetric ставит запрещающий маршрут впереди системного: чем меньше
// метрика, тем выше приоритет.
const ipv6BlockMetric = "1"

// HasIPv6Connectivity сообщает, есть ли у системы маршрут по умолчанию для
// IPv6. Без него блокировать нечего и трогать таблицу маршрутов незачем.
func HasIPv6Connectivity() bool {
	out, err := exec.Command("ip", "-6", "route", "show", "default").Output()
	if err != nil {
		return false
	}
	return strings.Contains(string(out), "default")
}

// BlockIPv6 запрещает весь исходящий IPv6 на время работы туннеля.
//
// Туннель возит только IPv4, поэтому при включённом полном туннеле IPv6-трафик
// уходил бы мимо него с настоящим адресом. Для сайта с поддержкой IPv6 это
// означает, что он видит реальный адрес, хотя пользователь считает себя
// скрытым, - утечка обиднее любой другой, потому что незаметна.
//
// Запрещающий маршрут выбран вместо отключения IPv6 через sysctl намеренно:
// он снимается одной командой и не трогает настройки интерфейсов, которые
// потом пришлось бы восстанавливать.
func BlockIPv6() error {
	err := run("ip", "-6", "route", "add", "unreachable", "default", "metric", ipv6BlockMetric)
	if err != nil && !isExists(err) {
		return err
	}
	return nil
}

// UnblockIPv6 снимает запрет, поставленный BlockIPv6.
func UnblockIPv6() error {
	return run("ip", "-6", "route", "del", "unreachable", "default", "metric", ipv6BlockMetric)
}
