package client

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// State - в каком состоянии находится туннель.
type State int

const (
	// StateStopped - клиент не запущен либо остановлен.
	StateStopped State = iota
	// StateConnecting - идёт подключение или рукопожатие.
	StateConnecting
	// StateConnected - туннель поднят, трафик идёт.
	StateConnected
	// StateReconnecting - связь оборвалась, ждём следующей попытки.
	StateReconnecting
)

// String возвращает состояние в виде, пригодном и для журнала, и для показа
// пользователю приложения.
func (s State) String() string {
	switch s {
	case StateConnecting:
		return "подключение"
	case StateConnected:
		return "подключено"
	case StateReconnecting:
		return "переподключение"
	default:
		return "остановлено"
	}
}

// Status - снимок состояния туннеля.
//
// Нужен тем, кто встраивает ядро: показать пользователю, что происходит,
// без разбора журнала. Все поля заполнены по состоянию на момент вызова.
type Status struct {
	State State
	// Address - виртуальный адрес, выданный сервером. Пуст, пока не подключены.
	Address netip.Prefix
	// Server - адрес сервера из конфигурации.
	Server string
	// Interface - имя интерфейса туннеля.
	Interface string
	// MTU, применённый к интерфейсу. Может отличаться от предложенного
	// сервером, если путь не держит.
	MTU int
	// Since - когда состояние стало текущим.
	Since time.Time
	// RxBytes и TxBytes - объём расшифрованного и зашифрованного трафика
	// с момента запуска, без учёта служебных данных.
	RxBytes uint64
	TxBytes uint64
	// LastError - причина последнего обрыва. Пусто, если обрывов не было.
	LastError string
}

// Connected сообщает, что туннель готов передавать трафик.
func (s Status) Connected() bool { return s.State == StateConnected }

// StateFunc вызывается при каждой смене состояния.
//
// Вызов происходит из внутренних горутин ядра, поэтому обработчик должен
// возвращаться быстро: долгая работа в нём задержит переподключение.
type StateFunc func(Status)

// status хранит изменяемую часть состояния клиента.
type status struct {
	mu        sync.RWMutex
	state     State
	address   netip.Prefix
	iface     string
	mtu       int
	since     time.Time
	lastError string

	// Счётчики трафика обновляются из циклов пересылки на каждый пакет,
	// поэтому вынесены из-под мьютекса.
	rx atomic.Uint64
	tx atomic.Uint64

	onState StateFunc
}

// set меняет состояние и уведомляет подписчика.
func (s *status) set(state State, err string) {
	s.mu.Lock()
	if s.state == state && s.lastError == err {
		s.mu.Unlock()
		return
	}
	s.state = state
	s.lastError = err
	s.since = time.Now()
	notify := s.onState
	s.mu.Unlock()

	if notify != nil {
		notify(s.snapshot())
	}
}

// setTunnel запоминает параметры поднятого туннеля.
func (s *status) setTunnel(iface string, address netip.Prefix, mtu int) {
	s.mu.Lock()
	s.iface = iface
	s.address = address
	s.mtu = mtu
	s.mu.Unlock()
}

func (s *status) snapshot() Status {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return Status{
		State:     s.state,
		Address:   s.address,
		Interface: s.iface,
		MTU:       s.mtu,
		Since:     s.since,
		RxBytes:   s.rx.Load(),
		TxBytes:   s.tx.Load(),
		LastError: s.lastError,
	}
}
