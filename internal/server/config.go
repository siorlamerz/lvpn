package server

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"time"

	"github.com/statamirov/lvpn/noise"
)

// Role определяет полномочия пира.
type Role string

const (
	// RoleAdmin - пир вправе управлять списком доступа по туннелю.
	RoleAdmin Role = "admin"
	// RoleUser - обычный пир, только доступ в сеть.
	RoleUser Role = "user"
)

// Valid сообщает, что роль известна.
func (r Role) Valid() bool { return r == RoleAdmin || r == RoleUser }

// PeerConfig - запись списка доступа. Клиент без своего публичного ключа
// в этом списке не пройдёт рукопожатие.
type PeerConfig struct {
	Name      string          `json:"name"`
	PublicKey noise.PublicKey `json:"public_key"`
	// Address закрепляет за пиром постоянный виртуальный адрес.
	// Если не задан, адрес выдаётся из пула.
	Address netip.Addr `json:"address,omitempty"`
	// Role по умолчанию зависит от источника: пиры из конфигурации -
	// администраторы, пиры из хранилища - обычные пользователи. Пир из
	// конфигурации можно явно понизить до "user".
	Role Role `json:"role,omitempty"`
	// ExpiresAt - момент окончания доступа. Пустое значение означает
	// бессрочный доступ. Просроченный пир не проходит рукопожатие,
	// а уже подключённый отключается при следующей проверке.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	// QuotaBytes - лимит трафика в байтах, считая обе стороны. Ноль
	// означает безлимит.
	QuotaBytes uint64 `json:"quota_bytes,omitempty"`
	// UsedBytes - израсходованный трафик. Поле изменяемое: сервер
	// накапливает его по ходу работы и сохраняет в хранилище, иначе
	// перезапуск обнулял бы расход и лимит ничего бы не значил.
	UsedBytes uint64 `json:"used_bytes,omitempty"`
}

// Expired сообщает, что срок доступа пира истёк.
func (p PeerConfig) Expired(now time.Time) bool {
	return p.ExpiresAt != nil && now.After(*p.ExpiresAt)
}

// QuotaExceeded сообщает, что пир исчерпал лимит трафика.
func (p PeerConfig) QuotaExceeded() bool {
	return p.QuotaBytes > 0 && p.UsedBytes >= p.QuotaBytes
}

// AccessDenied объединяет причины отказа в доступе; пустая строка означает,
// что пир вправе подключаться.
func (p PeerConfig) AccessDenied(now time.Time) string {
	switch {
	case p.Expired(now):
		return "срок доступа истёк"
	case p.QuotaExceeded():
		return "исчерпан лимит трафика"
	default:
		return ""
	}
}

// displayName возвращает имя для логов: у безымянного пира - начало ключа.
func (p PeerConfig) displayName() string {
	if p.Name != "" {
		return p.Name
	}
	return p.PublicKey.String()[:8]
}

// Config - конфигурация сервера.
type Config struct {
	// Listen - адрес UDP-сокета QUIC, например ":51820".
	Listen string `json:"listen"`
	// PrivateKey - статический ключ сервера; его публичную часть прописывают клиенты.
	PrivateKey noise.PrivateKey `json:"private_key"`
	// Subnet - адресное пространство туннеля, например "10.9.0.0/24".
	Subnet netip.Prefix `json:"subnet"`
	// Address - виртуальный адрес самого сервера. По умолчанию первый в подсети.
	Address netip.Addr `json:"address,omitempty"`
	// TLSServerName - имя в самоподписанном сертификате. Пассивный DPI его
	// не видит, но активный пробинг сервера - да, поэтому имя лучше выбрать
	// правдоподобное и совпадающее с sni у клиентов.
	TLSServerName string `json:"tls_server_name,omitempty"`
	// TunName - имя интерфейса; пустое значение отдаёт выбор ядру.
	TunName string `json:"tun_name,omitempty"`
	// MTU туннеля. Оставляет запас под заголовки QUIC и AEAD.
	MTU int `json:"mtu,omitempty"`
	// Routes - подсети, которые сервер просит клиентов завернуть в туннель.
	// Пустой список означает доступ только к самой подсети туннеля.
	Routes []netip.Prefix `json:"routes,omitempty"`
	// DNS - резолверы, предлагаемые клиентам.
	DNS []netip.Addr `json:"dns,omitempty"`
	// EgressInterface - внешний интерфейс для NAT, например "eth0".
	EgressInterface string `json:"egress_interface,omitempty"`
	// SetupNAT включает ip_forward и правило MASQUERADE при старте.
	SetupNAT bool `json:"setup_nat,omitempty"`
	// AllowPeerToPeer разрешает клиентам общаться между собой через сервер.
	AllowPeerToPeer bool `json:"allow_peer_to_peer,omitempty"`
	// PeerStorePath - файл с пирами, добавленными на работающем сервере.
	// Это изменяемое состояние демона, поэтому по умолчанию оно в /var/lib,
	// а не рядом с конфигурацией, которую правит человек.
	PeerStorePath string `json:"peer_store,omitempty"`
	// AdminSocket - unix-сокет управления списком доступа.
	AdminSocket string `json:"admin_socket,omitempty"`
	// Peers - список доступа.
	Peers []PeerConfig `json:"peers"`
}

// DefaultMTU выбран по бюджету, который доступен с первого пакета.
//
// Ограничение задаёт не путь, а QUIC: до определения MTU пути quic-go шлёт
// пакеты по 1280 байт. Из них уходит ~25 на заголовок и тег, ~3 на кадр
// датаграммы и 25 на нашу обвязку - остаётся около 1227 байт внутреннего
// пакета. Всё, что больше, отбрасывается, пока определение MTU не поднимет
// размер пакета, а оно срабатывает не всегда: путь может резать MTU молча,
// без ICMP.
//
// Отсюда 1200 - значение, которое работает сразу и везде. Верхняя граница
// на пути в 1500 байт около 1419, но это потолок уже после определения MTU
// пути, а не безопасный старт.
//
// Есть и обратная сторона: детекторы VPN смотрят на MSS в TCP-заголовке,
// и 1200 - характерная примета IPsec. Поднимать значение стоит, только
// убедившись, что путь держит: проверяется через ping -M do (см. README).
const DefaultMTU = 1200

// DefaultPeerStore - изменяемое состояние демона по умолчанию.
const DefaultPeerStore = "/var/lib/lvpn/peers.json"

// DefaultAdminSocket - сокет управления по умолчанию.
const DefaultAdminSocket = "/run/lvpn/admin.sock"

// DefaultListen - порт по умолчанию. UDP/443 выбран ради маскировки:
// это порт HTTP/3, где QUIC-трафик выглядит уместно. Канонический порт
// WireGuard (51820) - наоборот, самый профилированный VPN-порт.
const DefaultListen = ":443"

// LoadConfig читает конфигурацию из JSON-файла и проверяет её.
func LoadConfig(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("server: чтение конфига: %w", err)
	}

	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("server: разбор конфига %s: %w", path, err)
	}
	if err := cfg.normalize(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// normalize подставляет значения по умолчанию и отвергает заведомо
// нерабочие сочетания до того, как мы тронем сеть.
func (c *Config) normalize() error {
	if c.Listen == "" {
		c.Listen = DefaultListen
	}
	if c.MTU == 0 {
		c.MTU = DefaultMTU
	}
	if c.PeerStorePath == "" {
		c.PeerStorePath = DefaultPeerStore
	}
	if c.AdminSocket == "" {
		c.AdminSocket = DefaultAdminSocket
	}
	if c.PrivateKey.IsZero() {
		return fmt.Errorf("server: не задан private_key (сгенерируйте через lvpn-keygen)")
	}
	if !c.Subnet.IsValid() {
		return fmt.Errorf("server: не задана подсеть туннеля (subnet)")
	}

	c.Subnet = c.Subnet.Masked()
	if !c.Subnet.Addr().Is4() {
		return fmt.Errorf("server: поддерживается только IPv4-подсеть, получено %s", c.Subnet)
	}

	if !c.Address.IsValid() {
		c.Address = c.Subnet.Addr().Next()
	}
	if !c.Subnet.Contains(c.Address) {
		return fmt.Errorf("server: адрес сервера %s вне подсети %s", c.Address, c.Subnet)
	}

	seen := make(map[noise.PublicKey]string, len(c.Peers))
	for i, p := range c.Peers {
		if p.PublicKey.IsZero() {
			return fmt.Errorf("server: у пира %q (#%d) не задан public_key", p.Name, i)
		}
		if prev, dup := seen[p.PublicKey]; dup {
			return fmt.Errorf("server: ключ пира %q дублирует %q", p.Name, prev)
		}
		seen[p.PublicKey] = p.Name

		if p.Role != "" && !p.Role.Valid() {
			return fmt.Errorf("server: у пира %q неизвестная роль %q (ожидается admin или user)", p.Name, p.Role)
		}
		if p.Address.IsValid() {
			if !c.Subnet.Contains(p.Address) {
				return fmt.Errorf("server: адрес пира %q (%s) вне подсети %s", p.Name, p.Address, c.Subnet)
			}
			if p.Address == c.Address {
				return fmt.Errorf("server: адрес пира %q совпадает с адресом сервера", p.Name)
			}
		}
	}
	// Пустой список peers допустим: пиров можно добавить на работающем
	// сервере через сокет управления. Администраторов при этом не будет -
	// управление останется только локальным.
	if c.SetupNAT && c.EgressInterface == "" {
		return fmt.Errorf("server: setup_nat требует egress_interface")
	}
	return nil
}
