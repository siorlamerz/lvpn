package client

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"

	"github.com/siorlamerz/lvpn/noise"
)

// Config - конфигурация клиента.
type Config struct {
	// Server - адрес сервера в виде host:port.
	Server string `json:"server"`
	// ServerKey - публичный ключ сервера. Именно он, а не TLS-сертификат,
	// определяет, с кем мы согласны разговаривать.
	ServerKey noise.PublicKey `json:"server_key"`
	// PrivateKey - статический ключ клиента; его публичная часть должна
	// быть в списке peers на сервере.
	PrivateKey noise.PrivateKey `json:"private_key"`
	// Name попадает в логи сервера, ни на что больше не влияет.
	Name string `json:"name,omitempty"`
	// TunName - имя интерфейса; пустое значение отдаёт выбор ядру.
	TunName string `json:"tun_name,omitempty"`
	// FullTunnel заворачивает в туннель весь IPv4-трафик, кроме пути до сервера.
	FullTunnel bool `json:"full_tunnel,omitempty"`
	// Routes - дополнительные подсети поверх тех, что предложил сервер.
	Routes []netip.Prefix `json:"routes,omitempty"`

	// SNI - имя, которое уедет в ClientHello открытым текстом.
	// Пустое значение означает: взять хост из Server, если это не IP-адрес.
	SNI string `json:"sni,omitempty"`

	// DNS переопределяет резолверы, предложенные сервером.
	DNS []netip.Addr `json:"dns,omitempty"`
	// KeepIPv6 оставляет исходящий IPv6 включённым при полном туннеле.
	//
	// По умолчанию он запрещается: туннель возит только IPv4, и без запрета
	// IPv6-трафик уходит мимо туннеля с настоящим адресом. Включайте, только
	// если понимаете, что тем самым возвращаете утечку.
	KeepIPv6 bool `json:"keep_ipv6,omitempty"`
	// KeepSystemDNS запрещает трогать системные настройки DNS.
	// По умолчанию клиент их меняет - иначе запросы уходят мимо туннеля
	// и выдают провайдеру всё, что вы открываете.
	KeepSystemDNS bool `json:"keep_system_dns,omitempty"`
}

// SNIOrDerived возвращает имя для ClientHello так же, как его выбирает клиент.
// Нужно внешним инструментам, подключающимся тем же способом.
func (c Config) SNIOrDerived() string { return c.serverName() }

// serverName выбирает SNI для ClientHello. Подключение по доменному имени
// даёт связное рукопожатие даром: клиент HTTP/3 отправил бы ровно его.
// При подключении по IP имя взять неоткуда - его задают явно.
func (c Config) serverName() string {
	if c.SNI != "" {
		return c.SNI
	}

	host, _, err := net.SplitHostPort(c.Server)
	if err != nil {
		return ""
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return ""
	}
	return host
}

// resolvers возвращает резолверы, которые клиент должен применить:
// собственная настройка имеет приоритет над предложением сервера.
func (c Config) resolvers(pushed []netip.Addr) []netip.Addr {
	if c.KeepSystemDNS {
		return nil
	}
	if len(c.DNS) > 0 {
		return c.DNS
	}
	return pushed
}

// LoadConfig читает конфигурацию клиента из JSON-файла.
func LoadConfig(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("client: чтение конфига: %w", err)
	}

	cfg, err := ParseConfig(data)
	if err != nil {
		return Config{}, fmt.Errorf("%w (файл %s)", err, path)
	}
	return cfg, nil
}

// ParseConfig разбирает конфигурацию из памяти.
//
// Нужен встраиваемым приложениям: у них конфигурация приходит из хранилища
// платформы или по сети, а не из файла на диске.
func ParseConfig(data []byte) (Config, error) {
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("client: разбор конфигурации: %w", err)
	}
	if err := cfg.validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// GenerateKeyPair создаёт пару ключей клиента в виде строк base64.
//
// Обёртка над noise.GenerateKey для тех, кому неудобно тянуть отдельный
// пакет ради одной операции, - например для мобильного фасада, где через
// границу проходят только простые типы.
func GenerateKeyPair() (privateKey, publicKey string, err error) {
	priv, pub, err := noise.GenerateKey()
	if err != nil {
		return "", "", err
	}
	return priv.String(), pub.String(), nil
}

func (c Config) validate() error {
	if c.Server == "" {
		return fmt.Errorf("client: не задан адрес сервера")
	}
	if c.ServerKey.IsZero() {
		return fmt.Errorf("client: не задан server_key")
	}
	if c.PrivateKey.IsZero() {
		return fmt.Errorf("client: не задан private_key (сгенерируйте через lvpn-keygen)")
	}
	return nil
}
