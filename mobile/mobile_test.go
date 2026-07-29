package mobile

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/siorlamerz/lvpn/client"
)

// Мобильный фасад - внешний договор с приложениями на Java и Swift.
// Ломать имена полей и поведение методов нельзя, поэтому они закреплены
// тестами наравне с логикой.

func testConfigJSON(t *testing.T) string {
	t.Helper()

	priv, _, err := client.GenerateKeyPair()
	if err != nil {
		t.Fatalf("генерация ключей: %v", err)
	}
	_, serverPub, err := client.GenerateKeyPair()
	if err != nil {
		t.Fatalf("генерация ключей сервера: %v", err)
	}

	cfg := map[string]any{
		"server":      "127.0.0.1:65000",
		"server_key":  serverPub,
		"private_key": priv,
		"name":        "test",
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("кодирование: %v", err)
	}
	return string(data)
}

// collectingLogger складывает записи, чтобы проверить, что журнал доходит.
type collectingLogger struct {
	mu      sync.Mutex
	entries []string
}

func (l *collectingLogger) Log(level, message string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries = append(l.entries, level+": "+message)
}

func (l *collectingLogger) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.entries)
}

// collectingListener складывает снимки состояния.
type collectingListener struct {
	mu     sync.Mutex
	states []string
}

func (l *collectingListener) OnState(statusJSON string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.states = append(l.states, statusJSON)
}

func (l *collectingListener) last() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.states) == 0 {
		return ""
	}
	return l.states[len(l.states)-1]
}

func decodeStatus(t *testing.T, raw string) statusJSON {
	t.Helper()

	var s statusJSON
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		t.Fatalf("состояние %q не разобралось: %v", raw, err)
	}
	return s
}

func TestStatusIsValidJSONBeforeStart(t *testing.T) {
	tunnel := NewTunnel()

	// Приложение вправе спросить состояние в любой момент, в том числе
	// до запуска, и обязано получить разбираемый JSON.
	s := decodeStatus(t, tunnel.Status())

	if s.Connected {
		t.Fatal("неподключённый туннель отмечен как подключённый")
	}
	if s.StateText == "" {
		t.Fatal("состояние без текстового описания")
	}
	if tunnel.IsRunning() {
		t.Fatal("незапущенный туннель отмечен как запущенный")
	}
}

func TestStartRejectsBadInput(t *testing.T) {
	tests := map[string]struct {
		config string
		fd     int
		mtu    int
	}{
		"мусор вместо конфигурации": {"{не json", 0, 1400},
		"конфигурация без ключей":   {`{"server":"1.2.3.4:443"}`, 0, 1400},
		"отрицательный дескриптор":  {"", -1, 1400},
		"нулевой MTU":               {"", 0, 0},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			cfg := tc.config
			if cfg == "" {
				cfg = testConfigJSON(t)
			}

			tunnel := NewTunnel()
			if err := tunnel.Start(cfg, tc.fd, tc.mtu); err == nil {
				tunnel.Stop()
				t.Fatal("некорректный запуск принят")
			}
			// Неудачный запуск не должен оставлять туннель «запущенным».
			if tunnel.IsRunning() {
				t.Fatal("после отказа туннель считается запущенным")
			}
		})
	}
}

func TestStartTwiceIsRejected(t *testing.T) {
	tunnel := NewTunnel()
	devFD := openTestFD(t)

	if err := tunnel.Start(testConfigJSON(t), devFD, 1400); err != nil {
		t.Fatalf("запуск: %v", err)
	}
	defer tunnel.Stop()

	// Второй запуск поверх работающего затёр бы первый и оставил висеть
	// его горутины, поэтому он отвергается.
	err := tunnel.Start(testConfigJSON(t), openTestFD(t), 1400)
	if err == nil {
		t.Fatal("повторный запуск принят")
	}
	if !strings.Contains(err.Error(), "уже запущен") {
		t.Fatalf("ошибка %q не объясняет причину", err)
	}
}

func TestStopIsIdempotent(t *testing.T) {
	tunnel := NewTunnel()

	// Остановка того, что не запускали, обязана быть безвредной:
	// приложение зовёт Stop из обработчика закрытия, не разбираясь.
	if err := tunnel.Stop(); err != nil {
		t.Fatalf("остановка неработающего туннеля: %v", err)
	}

	if err := tunnel.Start(testConfigJSON(t), openTestFD(t), 1400); err != nil {
		t.Fatalf("запуск: %v", err)
	}
	if err := tunnel.Stop(); err != nil {
		t.Fatalf("остановка: %v", err)
	}
	if err := tunnel.Stop(); err != nil {
		t.Fatalf("повторная остановка: %v", err)
	}
	if tunnel.IsRunning() {
		t.Fatal("после остановки туннель считается запущенным")
	}
}

func TestRunningTunnelReportsState(t *testing.T) {
	tunnel := NewTunnel()
	listener := &collectingListener{}
	logger := &collectingLogger{}

	tunnel.SetStateListener(listener)
	tunnel.SetLogger(logger)

	// Сервера нет, подключение не состоится - но состояние обязано
	// меняться и доходить до приложения.
	if err := tunnel.Start(testConfigJSON(t), openTestFD(t), 1400); err != nil {
		t.Fatalf("запуск: %v", err)
	}
	defer tunnel.Stop()

	if !tunnel.IsRunning() {
		t.Fatal("запущенный туннель не отмечен как запущенный")
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if raw := listener.last(); raw != "" {
			s := decodeStatus(t, raw)
			if s.StateText == "" {
				t.Fatalf("состояние без описания: %+v", s)
			}
			// Заодно убеждаемся, что Status отдаёт то же самое.
			decodeStatus(t, tunnel.Status())
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("состояние так и не пришло (записей журнала: %d)", logger.count())
}

func TestGenerateKeyPairReturnsUsableKeys(t *testing.T) {
	raw, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("генерация: %v", err)
	}

	var keys map[string]string
	if err := json.Unmarshal([]byte(raw), &keys); err != nil {
		t.Fatalf("результат не разобрался: %v", err)
	}

	priv, pub := keys["private_key"], keys["public_key"]
	if priv == "" || pub == "" {
		t.Fatalf("неполная пара: %v", keys)
	}
	if priv == pub {
		t.Fatal("приватный и публичный ключи совпали")
	}

	// Ключи должны подходить в конфигурацию как есть.
	cfg := `{"server":"1.2.3.4:443","server_key":"` + pub + `","private_key":"` + priv + `"}`
	if _, err := client.ParseConfig([]byte(cfg)); err != nil {
		t.Fatalf("сгенерированные ключи не приняты конфигурацией: %v", err)
	}
}

func TestStatusFieldNamesAreStable(t *testing.T) {
	// Имена полей - часть договора с приложениями на Java и Swift.
	// Их переименование ломает разбор на той стороне молча.
	raw := encodeStatus(client.Status{})

	var fields map[string]any
	if err := json.Unmarshal([]byte(raw), &fields); err != nil {
		t.Fatalf("разбор: %v", err)
	}

	for _, name := range []string{"state", "state_text", "connected", "rx_bytes", "tx_bytes"} {
		if _, ok := fields[name]; !ok {
			t.Errorf("в состоянии нет обязательного поля %q", name)
		}
	}
}

// failingProtector отказывает в защите сокета.
type failingProtector struct{}

func (failingProtector) Protect(int) bool { return false }

func TestSocketProtectorFailureStopsConnection(t *testing.T) {
	tunnel := NewTunnel()
	listener := &collectingListener{}

	// Без защиты сокета на Android пакеты ушли бы в туннель, который сами
	// же обслуживают. Отказ защиты обязан прерывать подключение, а не
	// приводить к молчаливому зацикливанию.
	tunnel.SetSocketProtector(failingProtector{})
	tunnel.SetStateListener(listener)

	if err := tunnel.Start(testConfigJSON(t), openTestFD(t), 1400); err != nil {
		t.Fatalf("запуск: %v", err)
	}
	defer tunnel.Stop()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if raw := listener.last(); raw != "" {
			s := decodeStatus(t, raw)
			if s.LastError != "" && strings.Contains(s.LastError, "сокет") {
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("отказ защиты сокета не отражён в состоянии")
}
