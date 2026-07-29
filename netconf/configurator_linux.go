package netconf

import (
	"errors"
	"log/slog"
	"net/netip"
)

// System - настройка сети через утилиты Linux.
//
// Хранит состояние между вызовами, потому что Apply вызывается заново после
// каждого переподключения: адрес и маршруты чаще всего те же самые, и
// переделывать их незачем.
type System struct {
	log *slog.Logger

	iface       string
	applied     netip.Prefix // адрес, уже настроенный на интерфейсе
	pinned      netip.Addr   // адрес сервера, выведенный из-под туннеля
	dnsSet      bool
	ipv6Blocked bool

	// Предупреждения не должны повторяться на каждом переподключении:
	// обрыв связи не делает их новее.
	warnedDNS bool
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
		if s.applied.IsValid() {
			// Сервер выдал другой адрес - прежний нужно убрать, иначе
			// на интерфейсе повиснут оба.
			if err := FlushAddresses(cfg.Interface); err != nil {
				return err
			}
		}
		if err := Configure(cfg.Interface, cfg.Address, cfg.MTU); err != nil {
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

// applyIPv6Policy закрывает утечку IPv6 при полном туннеле.
//
// В раздельном туннеле запрещать IPv6 незачем: пользователь сознательно
// оставил часть трафика вне туннеля, и обрубать ему половину интернета
// мы не вправе.
func (s *System) applyIPv6Policy(cfg Settings) error {
	if !cfg.FullTunnel || !cfg.BlockIPv6 || s.ipv6Blocked {
		return nil
	}
	if !HasIPv6Connectivity() {
		// Блокировать нечего: у системы и так нет выхода в IPv6.
		return nil
	}

	if err := BlockIPv6(); err != nil {
		return err
	}
	s.ipv6Blocked = true
	s.log.Info("исходящий IPv6 запрещён: туннель возит только IPv4")
	return nil
}

// applyDNS привязывает резолверы к интерфейсу туннеля.
//
// Каждому резолверу прописывается маршрут через туннель. В полном туннеле
// он избыточен, а в раздельном - обязателен: без него запросы к 1.1.1.1
// уходили бы мимо туннеля, то есть ровно туда, откуда мы их уводим.
func (s *System) applyDNS(cfg Settings) error {
	if len(cfg.DNS) == 0 {
		return nil
	}

	for _, server := range cfg.DNS {
		if !server.Is4() {
			s.warnOnce(&s.warnedDNS, "резолвер IPv6 пропущен: маршрутизация только IPv4", "dns", server)
			continue
		}
		if err := AddRoute(cfg.Interface, netip.PrefixFrom(server, 32)); err != nil {
			return err
		}
	}

	if err := SetDNS(cfg.Interface, cfg.DNS); err != nil {
		if errors.Is(err, ErrNoResolved) {
			// Без systemd-resolved остаётся только сказать, что делать руками:
			// переписывать resolv.conf за спиной у системы мы не станем.
			s.warnOnce(&s.warnedDNS,
				"systemd-resolved не найден, DNS не настроен - запросы пойдут мимо туннеля; "+
					"пропишите резолверы вручную или отключите управление DNS",
				"dns", cfg.DNS)
			return nil
		}
		return err
	}

	s.dnsSet = true
	s.log.Info("DNS направлен в туннель", "dns", cfg.DNS, "interface", cfg.Interface)
	return nil
}

// enableFullTunnel заворачивает весь трафик в туннель, предварительно прибив
// маршрут до самого сервера к обычному шлюзу. Без этого исключения пакеты
// QUIC уходили бы в туннель, который они же и обслуживают.
func (s *System) enableFullTunnel(cfg Settings) error {
	if !cfg.ServerIP.IsValid() || !cfg.ServerIP.Is4() {
		return errors.New("netconf: полный туннель требует IPv4-адрес сервера")
	}

	if s.pinned != cfg.ServerIP {
		gateway, iface, err := DefaultRoute()
		if err != nil {
			return err
		}
		if err := AddHostRoute(cfg.ServerIP, gateway, iface); err != nil {
			return err
		}
		if s.pinned.IsValid() {
			_ = DelHostRoute(s.pinned)
		}
		s.pinned = cfg.ServerIP
		s.log.Info("маршрут до сервера выведен из туннеля",
			"server", cfg.ServerIP, "gateway", gateway)
	}

	if err := SetDefaultViaTunnel(cfg.Interface); err != nil {
		return err
	}
	s.log.Info("весь трафик направлен в туннель", "interface", cfg.Interface)
	return nil
}

// Close возвращает системные настройки в исходное состояние.
func (s *System) Close() error {
	// DNS откатываем первым: интерфейс ещё жив, resolved найдёт, что чистить.
	if s.dnsSet {
		if err := RevertDNS(s.iface); err != nil {
			s.log.Debug("не удалось вернуть настройки DNS", "error", err)
		}
		s.dnsSet = false
	}
	if s.pinned.IsValid() {
		if err := DelHostRoute(s.pinned); err != nil {
			s.log.Debug("не удалось снять маршрут до сервера", "error", err)
		}
		s.pinned = netip.Addr{}
	}
	if s.ipv6Blocked {
		if err := UnblockIPv6(); err != nil {
			s.log.Warn("не удалось снять запрет IPv6, снимите вручную",
				"команда", "ip -6 route del unreachable default metric 1", "error", err)
		}
		s.ipv6Blocked = false
	}
	// Маршруты, привязанные к интерфейсу, ядро снимет вместе с ним.
	return nil
}

func (s *System) warnOnce(flag *bool, msg string, args ...any) {
	if *flag {
		return
	}
	*flag = true
	s.log.Warn(msg, args...)
}
