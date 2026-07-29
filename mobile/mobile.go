// Package mobile - фасад ядра для мобильных приложений.
//
// Через границу gomobile проходит узкий набор типов: числа, строки, bool,
// []byte, error и интерфейсы с такими же сигнатурами. Ни мапы, ни срезы,
// ни произвольные структуры туда не пролезают, поэтому отдавать наружу
// client.Options нельзя. Здесь всё сведено к строкам и числам.
//
// Сборка:
//
//	gomobile bind -target=android -o lvpn.aar   github.com/siorlamerz/lvpn/mobile
//	gomobile bind -target=ios     -o Lvpn.xcframework github.com/siorlamerz/lvpn/mobile
//
// Порядок работы в приложении: система создаёт туннель и отдаёт дескриптор
// (VpnService.Builder на Android, NEPacketTunnelProvider на iOS), дескриптор
// вместе с конфигурацией передаётся в Start. Адрес, маршруты и DNS система
// настраивает сама, ядро только возит пакеты.
package mobile

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/siorlamerz/lvpn/client"
	"github.com/siorlamerz/lvpn/device"
	"github.com/siorlamerz/lvpn/netconf"
)

// Logger принимает записи журнала ядра.
// Реализуется на стороне приложения: на Android через интерфейс Java,
// на iOS через протокол Swift.
type Logger interface {
	// Log вызывается для каждой записи. Уровень - одно из
	// "debug", "info", "warn", "error".
	Log(level string, message string)
}

// SocketProtector выводит сокет ядра из-под туннеля.
//
// Обязателен на Android: VpnService заворачивает в туннель весь трафик
// приложения, включая его собственный, и без защиты пакеты QUIC ушли бы
// в туннель, который они же и обслуживают. Реализуется вызовом
// VpnService.protect(fd).
//
// На iOS не нужен: NEPacketTunnelProvider трафик расширения в туннель
// не заворачивает.
type SocketProtector interface {
	// Protect возвращает true, если сокет удалось вывести из-под туннеля.
	Protect(fd int) bool
}

// StateListener получает уведомления о смене состояния туннеля.
type StateListener interface {
	// OnState вызывается со снимком состояния в виде JSON, как его
	// возвращает Status.
	OnState(statusJSON string)
}

// Tunnel - управляемый туннель.
//
// Рассчитан на один экземпляр в приложении. Все методы безопасны для вызова
// из любого потока, в том числе из потока интерфейса: ничего блокирующего
// в них нет.
type Tunnel struct {
	mu        sync.Mutex
	cancel    context.CancelFunc
	done      chan struct{}
	current   *client.Client
	logger    Logger
	listener  StateListener
	protector SocketProtector
}

// NewTunnel создаёт неподключённый туннель.
func NewTunnel() *Tunnel { return &Tunnel{} }

// SetLogger направляет журнал ядра в приложение.
// Вызывать до Start; повторный вызов на работающем туннеле ничего не меняет.
func (t *Tunnel) SetLogger(l Logger) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.logger = l
}

// SetStateListener подписывает приложение на смену состояния.
func (t *Tunnel) SetStateListener(l StateListener) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.listener = l
}

// SetSocketProtector задаёт защиту сокета. На Android вызывать обязательно,
// до Start, иначе подключение не состоится.
func (t *Tunnel) SetSocketProtector(p SocketProtector) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.protector = p
}

// Start поднимает туннель поверх переданного дескриптора и возвращается
// сразу, не дожидаясь подключения. За ходом дела следят через
// SetStateListener или опросом Status.
//
// configJSON - содержимое client.json. Дескриптор дублируется внутри,
// поэтому исходный можно закрыть сразу после вызова.
func (t *Tunnel) Start(configJSON string, fd int, mtu int) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.cancel != nil {
		return fmt.Errorf("mobile: туннель уже запущен")
	}

	cfg, err := client.ParseConfig([]byte(configJSON))
	if err != nil {
		return err
	}

	dev, err := device.FromFD(fd, "tun0", mtu)
	if err != nil {
		return err
	}

	listener := t.listener
	protector := t.protector

	opts := client.Options{
		Device: dev,
		// Адрес, маршруты и DNS уже настроила система при создании туннеля.
		Network: netconf.Noop{},
		Logger:  slog.New(newHandler(t.logger)),
		OnState: func(s client.Status) {
			if listener != nil {
				listener.OnState(encodeStatus(s))
			}
		},
	}

	if protector != nil {
		opts.ProtectSocket = func(fd uintptr) error {
			if !protector.Protect(int(fd)) {
				return fmt.Errorf("приложение не смогло защитить сокет")
			}
			return nil
		}
	}

	core := client.NewWithOptions(cfg, opts)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	t.cancel = cancel
	t.done = done
	t.current = core

	// Run блокирующий, а приложение вызывает Start из потока интерфейса,
	// поэтому уводим его в отдельную горутину.
	go func() {
		defer close(done)
		_ = core.Run(ctx)
	}()
	return nil
}

// Stop останавливает туннель и ждёт, пока освободятся ресурсы.
// Повторный вызов на остановленном туннеле безвреден.
func (t *Tunnel) Stop() error {
	t.mu.Lock()
	cancel, done := t.cancel, t.done
	t.cancel, t.done = nil, nil
	t.mu.Unlock()

	if cancel == nil {
		return nil
	}
	cancel()

	// Ждём завершения, но не бесконечно: подвисший цикл не должен
	// заморозить приложение при закрытии.
	select {
	case <-done:
		return nil
	case <-time.After(5 * time.Second):
		return fmt.Errorf("mobile: туннель не остановился за 5 секунд")
	}
}

// IsRunning сообщает, запущен ли туннель. Это не то же самое, что
// подключён: сразу после Start туннель запущен, но ещё подключается.
func (t *Tunnel) IsRunning() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.cancel != nil
}

// Status возвращает снимок состояния в виде JSON.
//
// Поля: state (число), state_text, connected, address, server, interface,
// mtu, rx_bytes, tx_bytes, since (RFC 3339), last_error.
func (t *Tunnel) Status() string {
	t.mu.Lock()
	core := t.current
	running := t.cancel != nil
	t.mu.Unlock()

	if core == nil || !running {
		return encodeStatus(client.Status{})
	}
	return encodeStatus(core.Status())
}

// statusJSON - представление состояния для приложения.
// Отдельный тип, а не client.Status: имена полей в JSON часть внешнего
// договора, и менять их вслед за внутренними переименованиями нельзя.
type statusJSON struct {
	State     int    `json:"state"`
	StateText string `json:"state_text"`
	Connected bool   `json:"connected"`
	Address   string `json:"address,omitempty"`
	Server    string `json:"server,omitempty"`
	Interface string `json:"interface,omitempty"`
	MTU       int    `json:"mtu,omitempty"`
	RxBytes   uint64 `json:"rx_bytes"`
	TxBytes   uint64 `json:"tx_bytes"`
	Since     string `json:"since,omitempty"`
	LastError string `json:"last_error,omitempty"`
}

func encodeStatus(s client.Status) string {
	out := statusJSON{
		State:     int(s.State),
		StateText: s.State.String(),
		Connected: s.Connected(),
		Server:    s.Server,
		Interface: s.Interface,
		MTU:       s.MTU,
		RxBytes:   s.RxBytes,
		TxBytes:   s.TxBytes,
		LastError: s.LastError,
	}
	if s.Address.IsValid() {
		out.Address = s.Address.String()
	}
	if !s.Since.IsZero() {
		out.Since = s.Since.Format(time.RFC3339)
	}

	data, err := json.Marshal(out)
	if err != nil {
		// Структура заведомо сериализуема, но возвращать пустую строку
		// приложению всё равно нельзя: оно ждёт разбираемый JSON.
		return `{"state":0,"state_text":"остановлено","connected":false}`
	}
	return string(data)
}

// GenerateKeyPair создаёт пару ключей и возвращает её в виде JSON
// с полями private_key и public_key.
//
// Нужен приложениям, которые заводят клиента сами: приватный ключ
// при этом не покидает устройство.
func GenerateKeyPair() (string, error) {
	priv, pub, err := client.GenerateKeyPair()
	if err != nil {
		return "", err
	}
	data, err := json.Marshal(map[string]string{
		"private_key": priv,
		"public_key":  pub,
	})
	if err != nil {
		return "", err
	}
	return string(data), nil
}
