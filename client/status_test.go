package client

import (
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestStateHasReadableNames(t *testing.T) {
	// Названия видит пользователь приложения, поэтому пустых быть не должно
	// даже у значения вне известного диапазона.
	states := []State{StateStopped, StateConnecting, StateConnected, StateReconnecting, State(42)}
	seen := map[string]bool{}

	for _, s := range states {
		name := s.String()
		if name == "" {
			t.Fatalf("состояние %d без названия", int(s))
		}
		seen[name] = true
	}
	if len(seen) < 4 {
		t.Fatalf("названия состояний не различаются: %v", seen)
	}
}

func TestStatusNotifiesOnChange(t *testing.T) {
	var (
		mu       sync.Mutex
		received []State
	)

	s := &status{onState: func(st Status) {
		mu.Lock()
		defer mu.Unlock()
		received = append(received, st.State)
	}}

	s.set(StateConnecting, "")
	s.set(StateConnected, "")
	// Повтор того же состояния уведомления не порождает: иначе интерфейс
	// приложения перерисовывался бы на каждый пакет.
	s.set(StateConnected, "")
	s.set(StateReconnecting, "обрыв")

	mu.Lock()
	defer mu.Unlock()
	want := []State{StateConnecting, StateConnected, StateReconnecting}
	if len(received) != len(want) {
		t.Fatalf("получено %v, ожидалось %v", received, want)
	}
	for i := range want {
		if received[i] != want[i] {
			t.Fatalf("получено %v, ожидалось %v", received, want)
		}
	}
}

func TestStatusKeepsErrorText(t *testing.T) {
	s := &status{}
	s.set(StateReconnecting, "сервер недоступен")

	got := s.snapshot()
	if got.State != StateReconnecting {
		t.Fatalf("состояние %v", got.State)
	}
	if got.LastError != "сервер недоступен" {
		t.Fatalf("причина %q", got.LastError)
	}
	if got.Since.IsZero() {
		t.Fatal("не отмечено время смены состояния")
	}

	// Та же ошибка при том же состоянии - не новое событие.
	before := got.Since
	time.Sleep(2 * time.Millisecond)
	s.set(StateReconnecting, "сервер недоступен")
	if s.snapshot().Since != before {
		t.Fatal("повтор состояния переставил отметку времени")
	}
}

func TestStatusCarriesTunnelParameters(t *testing.T) {
	s := &status{}
	addr := netip.MustParsePrefix("10.9.0.10/24")

	s.setTunnel("tun0", addr, 1200)
	s.set(StateConnected, "")
	s.rx.Add(1500)
	s.tx.Add(900)

	got := s.snapshot()
	if got.Interface != "tun0" || got.Address != addr || got.MTU != 1200 {
		t.Fatalf("параметры туннеля не сохранились: %+v", got)
	}
	if got.RxBytes != 1500 || got.TxBytes != 900 {
		t.Fatalf("счётчики %d/%d", got.RxBytes, got.TxBytes)
	}
	if !got.Connected() {
		t.Fatal("подключённый туннель не отмечен как подключённый")
	}
}

func TestStatusIsSafeForConcurrentUse(t *testing.T) {
	// Снимок состояния запрашивают из интерфейса приложения, а счётчики
	// растут в циклах пересылки - гонка здесь была бы боевой.
	s := &status{}
	var wg sync.WaitGroup

	for i := 0; i < 4; i++ {
		wg.Add(3)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				s.rx.Add(1)
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				s.set(StateConnected, "")
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				_ = s.snapshot()
			}
		}()
	}
	wg.Wait()

	if got := s.snapshot().RxBytes; got != 800 {
		t.Fatalf("счётчик приёма %d, ожидалось 800", got)
	}
}

func TestClientStatusBeforeRun(t *testing.T) {
	c := New(Config{Server: "example.net:443"}, nil)

	// Приложение вправе спросить состояние до запуска.
	got := c.Status()
	if got.State != StateStopped {
		t.Fatalf("состояние до запуска %v", got.State)
	}
	if got.Server != "example.net:443" {
		t.Fatalf("адрес сервера %q", got.Server)
	}
	if got.Connected() {
		t.Fatal("незапущенный клиент отмечен как подключённый")
	}
}
