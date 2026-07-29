// Package server реализует серверную половину туннеля: принимает QUIC-соединения,
// проверяет пиров по списку доступа, раздаёт виртуальные адреса и маршрутизирует
// пакеты между клиентами и внешней сетью.
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/siorlamerz/lvpn/device"
	"github.com/siorlamerz/lvpn/internal/adminapi"
	"github.com/siorlamerz/lvpn/ipx"
	"github.com/siorlamerz/lvpn/netconf"
	"github.com/siorlamerz/lvpn/noise"
	"github.com/siorlamerz/lvpn/proto"
	"github.com/siorlamerz/lvpn/transport"
)

// handshakeTimeout ограничивает время от установки соединения до готовой сессии.
const handshakeTimeout = 10 * time.Second

// statsInterval - как часто в лог уходит сводка по подключённым пирам.
const statsInterval = time.Minute

// limitsCheckInterval - как часто сводится расход трафика и проверяются
// сроки и квоты. Реже - значит дольше терпеть исчерпанную подписку,
// чаще - лишние записи файла хранилища.
const limitsCheckInterval = 30 * time.Second

// quicNoError - штатное закрытие соединения.
const quicNoError = quic.ApplicationErrorCode(proto.CodeNoError)

// Server держит состояние работающего туннеля.
type Server struct {
	cfg        Config
	configPath string
	log        *slog.Logger
	pub        noise.PublicKey
	peers      *registry
	alloc      *allocator
	dev        device.Device
	listen     *quic.Listener
	started    time.Time

	mu    sync.RWMutex
	byIP  map[netip.Addr]*peer
	byKey map[noise.PublicKey]*peer
}

// New готовит сервер по конфигурации, ещё не трогая сеть.
// configPath нужен для перечитывания списка пиров по SIGHUP; пустое
// значение отключает эту возможность.
func New(cfg Config, configPath string, log *slog.Logger) (*Server, error) {
	pub, err := cfg.PrivateKey.Public()
	if err != nil {
		return nil, err
	}

	alloc, err := newAllocator(cfg.Subnet, nil)
	if err != nil {
		return nil, err
	}

	peers, err := newRegistry(cfg, alloc, newPeerStore(cfg.PeerStorePath))
	if err != nil {
		return nil, err
	}

	return &Server{
		cfg:        cfg,
		configPath: configPath,
		log:        log,
		pub:        pub,
		peers:      peers,
		alloc:      alloc,
		started:    time.Now(),
		byIP:       make(map[netip.Addr]*peer),
		byKey:      make(map[noise.PublicKey]*peer),
	}, nil
}

// Reload перечитывает конфигурацию и обновляет список пиров.
//
// Обновляется только список доступа: подсеть, MTU и параметры сети менять
// на работающем туннеле нельзя, не порвав все подключения, для этого
// сервер перезапускают.
func (s *Server) Reload() error {
	if s.configPath == "" {
		return fmt.Errorf("server: путь к конфигурации неизвестен")
	}

	cfg, err := LoadConfig(s.configPath)
	if err != nil {
		return err
	}
	if cfg.Subnet != s.cfg.Subnet || cfg.Address != s.cfg.Address {
		return fmt.Errorf("server: смена подсети требует перезапуска, список пиров не обновлён")
	}

	stale := s.peers.replaceStatic(cfg.Peers)
	for _, key := range stale {
		s.kick(key, "правила доступа изменены")
	}

	s.log.Info("конфигурация перечитана",
		"peers", len(s.peers.list()), "отключено", len(stale))
	return nil
}

// PublicKey возвращает статический публичный ключ сервера - его прописывают клиенты.
func (s *Server) PublicKey() noise.PublicKey { return s.pub }

// Run поднимает туннель и работает до отмены контекста или фатальной ошибки.
func (s *Server) Run(ctx context.Context) error {
	if err := s.setupNetwork(); err != nil {
		return err
	}
	defer s.teardownNetwork()

	tlsConf, err := transport.ServerTLS(s.cfg.TLSServerName)
	if err != nil {
		return err
	}
	s.listen, err = quic.ListenAddr(s.cfg.Listen, tlsConf, transport.QUICConfig())
	if err != nil {
		return fmt.Errorf("server: прослушивание %s: %w", s.cfg.Listen, err)
	}

	s.log.Info("сервер запущен",
		"listen", s.cfg.Listen,
		"interface", s.dev.Name(),
		"address", s.cfg.Address,
		"subnet", s.cfg.Subnet,
		"mtu", s.cfg.MTU,
		"public_key", s.pub.String(),
		"peers", len(s.peers.list()),
	)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Чтение из TUN и Accept блокируются внутри себя, поэтому отмену
	// контекста доводим до них закрытием самих ресурсов.
	go func() {
		<-ctx.Done()
		_ = s.listen.Close()
		_ = s.dev.Close()
	}()

	go s.reportStats(ctx)
	go s.enforceLimits(ctx)

	const loops = 3
	done := make(chan error, loops)
	go func() { done <- s.tunLoop(ctx) }()
	go func() { done <- s.acceptLoop(ctx) }()
	go func() { done <- s.serveAdminSocket(ctx, s.cfg.AdminSocket) }()

	err = <-done
	cancel()
	for i := 1; i < loops; i++ {
		<-done
	}

	if ctx.Err() != nil && errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

func (s *Server) setupNetwork() error {
	dev, err := device.OpenTUN(s.cfg.TunName, s.cfg.MTU)
	if err != nil {
		return err
	}
	s.dev = dev

	// Сервер держит на интерфейсе маску всей подсети туннеля: так ядро
	// само знает, что адреса клиентов достижимы через этот интерфейс.
	addr := netip.PrefixFrom(s.cfg.Address, s.cfg.Subnet.Bits())
	if err := netconf.Configure(dev.Name(), addr, s.cfg.MTU); err != nil {
		_ = dev.Close()
		return err
	}

	if s.cfg.SetupNAT {
		if err := netconf.EnableForwarding(); err != nil {
			_ = dev.Close()
			return err
		}
		if err := netconf.EnableNAT(s.cfg.Subnet, dev.Name(), s.cfg.EgressInterface); err != nil {
			_ = dev.Close()
			return err
		}
		s.log.Info("NAT настроен", "subnet", s.cfg.Subnet, "egress", s.cfg.EgressInterface)
	}
	return nil
}

func (s *Server) teardownNetwork() {
	if s.cfg.SetupNAT && s.dev != nil {
		if err := netconf.DisableNAT(s.cfg.Subnet, s.dev.Name(), s.cfg.EgressInterface); err != nil {
			s.log.Warn("не удалось снять правила NAT", "error", err)
		}
	}
	if s.dev != nil {
		_ = s.dev.Close()
	}
}

// tunLoop разбирает пакеты, которые ядро отдало в туннель, и раскладывает
// их по пирам согласно адресу назначения.
func (s *Server) tunLoop(ctx context.Context) error {
	buf := make([]byte, s.cfg.MTU)
	frame := make([]byte, 0, s.cfg.MTU+noise.Overhead)

	for {
		n, err := s.dev.Read(buf)
		if err != nil {
			if ctx.Err() != nil {
				return context.Canceled
			}
			return fmt.Errorf("server: чтение из TUN: %w", err)
		}

		packet := buf[:n]
		dst, ok := ipx.Dst(packet)
		if !ok {
			continue
		}

		target := s.peerByIP(dst)
		if target == nil {
			// Маршрута нет: получатель не подключён. Молча роняем пакет -
			// именно так ведёт себя обычный маршрутизатор без записи в таблице.
			continue
		}
		if err := target.send(frame, noise.FrameData, packet); err != nil {
			s.reportSendError(target, len(packet), err)
		}
	}
}

// reportSendError разбирает, почему пакет не ушёл пиру.
//
// Пакет, не влезший в датаграмму, роняется как обычным маршрутизатором,
// но молчать об этом нельзя: снаружи завышенный MTU выглядит как «интернет
// не работает» - мелкий трафик ходит, крупный пропадает. Клиент такое
// замечает у себя, а серверу нужна своя проверка: у него MTU один на всех,
// и путь до конкретного пира может оказаться уже.
func (s *Server) reportSendError(p *peer, size int, err error) {
	var tooLarge *quic.DatagramTooLargeError
	if !errors.As(err, &tooLarge) {
		s.log.Debug("не удалось отправить пакет пиру", "peer", p.name, "error", err)
		return
	}

	// Предупреждаем один раз на пира, дальше только считаем: на завышенном
	// MTU такие пакеты идут потоком и залили бы журнал.
	if p.oversized.Add(1) == 1 {
		s.log.Warn("пакеты не помещаются в туннель до пира: MTU слишком велик - "+
			"мелкий трафик пройдёт, крупный будет теряться; уменьшите mtu в конфигурации",
			"peer", p.name,
			"mtu", s.cfg.MTU,
			"размер_пакета", size,
			"подходит", int(tooLarge.MaxDatagramPayloadSize)-noise.Overhead)
	}
}

func (s *Server) acceptLoop(ctx context.Context) error {
	for {
		conn, err := s.listen.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return context.Canceled
			}
			return fmt.Errorf("server: приём соединения: %w", err)
		}
		go s.handleConn(ctx, conn)
	}
}

// handleConn проводит рукопожатие и, если пир прошёл проверку,
// обслуживает его дата-плейн до разрыва соединения.
func (s *Server) handleConn(ctx context.Context, conn *quic.Conn) {
	remote := conn.RemoteAddr()

	p, err := s.handshake(ctx, conn)
	if err != nil {
		s.log.Info("рукопожатие не состоялось", "remote", remote, "error", err)
		return
	}

	s.log.Info("пир подключился",
		"peer", p.name, "address", p.vip, "remote", remote)

	defer func() {
		_ = p.stream.Close()
		s.removePeer(p)
		s.log.Info("пир отключился", "peer", p.name, "address", p.vip,
			"rx_bytes", p.rxBytes.Load(), "tx_bytes", p.txBytes.Load())
	}()

	go s.controlLoop(ctx, p)

	s.peerLoop(ctx, p)
}

func (s *Server) handshake(ctx context.Context, conn *quic.Conn) (*peer, error) {
	hsCtx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()

	// Поток живёт до конца сессии: после рукопожатия по нему идут ротации.
	stream, err := conn.AcceptStream(hsCtx)
	if err != nil {
		conn.CloseWithError(quic.ApplicationErrorCode(proto.CodeProtocolError), "нет управляющего потока")
		return nil, fmt.Errorf("управляющий поток не открыт: %w", err)
	}

	deadline, _ := hsCtx.Deadline()
	_ = stream.SetDeadline(deadline)

	msg1, err := proto.ReadFrame(stream)
	if err != nil {
		conn.CloseWithError(quic.ApplicationErrorCode(proto.CodeProtocolError), "битое рукопожатие")
		return nil, fmt.Errorf("чтение первого сообщения: %w", err)
	}

	responder, err := noise.NewResponder(s.cfg.PrivateKey, proto.Prologue)
	if err != nil {
		conn.CloseWithError(quic.ApplicationErrorCode(proto.CodeProtocolError), "внутренняя ошибка")
		return nil, err
	}

	clientKey, payload, err := responder.ReadMessage1(msg1)
	if err != nil {
		conn.CloseWithError(quic.ApplicationErrorCode(proto.CodeAuthFailed), "рукопожатие отклонено")
		return nil, err
	}

	// Криптографически клиент уже доказал владение приватным ключом.
	// Осталось решить, пускаем ли мы владельца этого ключа внутрь.
	pc, allowed := s.peers.lookup(clientKey)
	if !allowed {
		conn.CloseWithError(quic.ApplicationErrorCode(proto.CodeAuthFailed), "ключ не в списке доступа")
		return nil, fmt.Errorf("неизвестный ключ %s", clientKey)
	}
	if reason := pc.AccessDenied(time.Now()); reason != "" {
		conn.CloseWithError(quic.ApplicationErrorCode(proto.CodeExpired), reason)
		return nil, fmt.Errorf("пиру %q отказано: %s", pc.displayName(), reason)
	}

	// Прошлое соединение этого же ключа освобождаем до выдачи адреса.
	// Обрыв часто остаётся незамеченным (смена NAT, засыпание ноутбука),
	// и клиент возвращается раньше, чем сработает таймаут простоя QUIC;
	// без вытеснения его закреплённый адрес всё ещё числился бы занятым.
	s.evictByKey(clientKey, pc.Name)

	var req proto.HandshakeRequest
	if err := proto.DecodeJSON(payload, &req); err != nil {
		conn.CloseWithError(quic.ApplicationErrorCode(proto.CodeProtocolError), "битая нагрузка")
		return nil, err
	}
	if req.Version != proto.Version {
		conn.CloseWithError(quic.ApplicationErrorCode(proto.CodeProtocolError), "версия протокола не совпала")
		return nil, fmt.Errorf("версия протокола %d, ожидалась %d", req.Version, proto.Version)
	}
	if !req.Fresh(time.Now()) {
		conn.CloseWithError(quic.ApplicationErrorCode(proto.CodeProtocolError), "часы разошлись")
		return nil, fmt.Errorf("рукопожатие несвежее (ts=%d)", req.Timestamp)
	}

	vip, pinned, err := s.assignAddress(pc)
	if err != nil {
		conn.CloseWithError(quic.ApplicationErrorCode(proto.CodeNoAddresses), "нет свободных адресов")
		return nil, err
	}

	resp := proto.HandshakeResponse{
		Version:          proto.Version,
		Address:          netip.PrefixFrom(vip, s.cfg.Subnet.Bits()),
		Server:           s.cfg.Address,
		MTU:              s.cfg.MTU,
		KeepaliveSeconds: int(transport.KeepAlivePeriod / time.Second),
		Routes:           s.cfg.Routes,
		DNS:              s.cfg.DNS,
	}
	respPayload, err := proto.EncodeJSON(resp)
	if err != nil {
		s.releaseAddress(vip, pinned)
		conn.CloseWithError(quic.ApplicationErrorCode(proto.CodeProtocolError), "внутренняя ошибка")
		return nil, err
	}

	msg2, epoch, err := responder.WriteMessage2(respPayload)
	if err != nil {
		s.releaseAddress(vip, pinned)
		conn.CloseWithError(quic.ApplicationErrorCode(proto.CodeProtocolError), "внутренняя ошибка")
		return nil, err
	}
	if err := proto.WriteFrame(stream, msg2); err != nil {
		s.releaseAddress(vip, pinned)
		conn.CloseWithError(quic.ApplicationErrorCode(proto.CodeProtocolError), "не отправлен ответ")
		return nil, err
	}

	// Сервер - отвечающая сторона, отсюда направление ключей.
	dataSend, dataRecv := epoch.DataKeys(false)
	dataSession, err := noise.NewSession(dataSend, dataRecv, epoch.Index)
	if err != nil {
		s.releaseAddress(vip, pinned)
		conn.CloseWithError(quic.ApplicationErrorCode(proto.CodeProtocolError), "внутренняя ошибка")
		return nil, err
	}

	ctrlSend, ctrlRecv := epoch.ControlKeys(false)
	ctrlSession, err := noise.NewSession(ctrlSend, ctrlRecv, 0)
	if err != nil {
		s.releaseAddress(vip, pinned)
		conn.CloseWithError(quic.ApplicationErrorCode(proto.CodeProtocolError), "внутренняя ошибка")
		return nil, err
	}

	// Дедлайн рукопожатия снимаем: дальше поток живёт до конца сессии.
	if err := stream.SetDeadline(time.Time{}); err != nil {
		s.releaseAddress(vip, pinned)
		conn.CloseWithError(quic.ApplicationErrorCode(proto.CodeProtocolError), "внутренняя ошибка")
		return nil, err
	}

	p := &peer{
		name:     pc.displayName(),
		role:     pc.Role,
		key:      clientKey,
		vip:      vip,
		conn:     conn,
		stream:   stream,
		keys:     noise.NewKeyring(dataSession),
		control:  proto.NewControlChannel(stream, ctrlSession),
		pinned:   pinned,
		chainKey: epoch.Next,
		epoch:    epoch.Index,
	}
	p.touch()
	p.lastRekey.Store(time.Now().UnixNano())
	s.addPeer(p)
	return p, nil
}

// controlLoop обслуживает ротацию ключей пира.
// Единственный читатель и писатель управляющего потока на стороне сервера.
func (s *Server) controlLoop(ctx context.Context, p *peer) {
	for {
		kind, payload, err := p.control.Receive()
		if err != nil {
			if ctx.Err() == nil {
				s.log.Debug("управляющий поток закрыт", "peer", p.name, "error", err)
			}
			return
		}

		switch kind {
		case noise.FrameRekeyInit:
			if err := s.handleRekeyInit(p, payload); err != nil {
				s.log.Info("ротация ключей не удалась", "peer", p.name, "error", err)
				p.conn.CloseWithError(
					quic.ApplicationErrorCode(proto.CodeProtocolError), "ротация ключей не удалась")
				return
			}

		case noise.FrameRekeyDone:
			epoch, err := proto.DecodeRekeyDone(payload)
			if err != nil {
				s.log.Info("битое подтверждение ротации", "peer", p.name, "error", err)
				return
			}
			// Клиент переключил отправку - переключаемся и мы.
			if err := p.keys.UseForSending(epoch); err != nil {
				s.log.Info("подтверждение на неизвестное поколение",
					"peer", p.name, "epoch", epoch, "error", err)
				return
			}
			p.lastRekey.Store(time.Now().UnixNano())
			s.log.Debug("ключи пира обновлены", "peer", p.name, "epoch", epoch)

		case noise.FrameAdminRequest:
			s.handleAdminOverTunnel(p, payload)

		default:
			s.log.Debug("неожиданное управляющее сообщение", "peer", p.name, "kind", kind)
		}
	}
}

// handleAdminOverTunnel выполняет команду управления, пришедшую от пира.
//
// Канал уже аутентифицирован рукопожатием Noise, поэтому личность
// отправителя сомнений не вызывает; остаётся проверить полномочия.
func (s *Server) handleAdminOverTunnel(p *peer, payload []byte) {
	var req adminapi.Request
	resp := adminapi.Response{}

	switch {
	case p.role != RoleAdmin:
		s.log.Info("пир без прав пытался управлять доступом", "peer", p.name)
		resp = adminapi.Errorf("команда требует прав администратора")
	default:
		if err := adminapi.Decode(payload, &req); err != nil {
			resp = adminapi.Errorf("%v", err)
		} else {
			s.log.Info("команда администратора", "peer", p.name, "command", req.Command)
			resp = s.handleAdmin(req)
		}
	}

	data, err := adminapi.Encode(resp)
	if err != nil {
		s.log.Warn("не удалось закодировать ответ управления", "peer", p.name, "error", err)
		return
	}
	if err := p.control.Send(noise.FrameAdminResponse, data); err != nil {
		s.log.Debug("не удалось отправить ответ управления", "peer", p.name, "error", err)
	}
}

// handleRekeyInit отвечает на запрос ротации и начинает принимать новое
// поколение, продолжая шифровать старым до подтверждения от клиента.
func (s *Server) handleRekeyInit(p *peer, payload []byte) error {
	requested, ephemeral, err := proto.DecodeRekey(payload)
	if err != nil {
		return err
	}
	if requested != (p.epoch+1)%noise.MaxEpochs {
		return fmt.Errorf("запрошено поколение %d, ожидалось %d", requested, (p.epoch+1)%noise.MaxEpochs)
	}

	var clientEphemeral noise.PublicKey
	copy(clientEphemeral[:], ephemeral)

	exchange, err := noise.NewRekeyExchange()
	if err != nil {
		return err
	}
	shared, err := exchange.Shared(clientEphemeral)
	if err != nil {
		return err
	}

	epoch := noise.Ratchet(p.chainKey, shared, requested)
	send, recv := epoch.DataKeys(false)
	session, err := noise.NewSession(send, recv, epoch.Index)
	if err != nil {
		return err
	}

	// Принимать новое поколение начинаем до ответа: иначе кадры клиента,
	// отправленные сразу после получения ответа, было бы нечем расшифровать.
	p.keys.Accept(session)

	response, err := proto.EncodeRekey(epoch.Index, exchange.Public[:])
	if err != nil {
		return err
	}
	if err := p.control.Send(noise.FrameRekeyAck, response); err != nil {
		return err
	}

	p.chainKey = epoch.Next
	p.epoch = epoch.Index
	return nil
}

// peerLoop разбирает датаграммы пира до разрыва соединения.
func (s *Server) peerLoop(ctx context.Context, p *peer) {
	plaintext := make([]byte, 0, s.cfg.MTU)
	frame := make([]byte, 0, s.cfg.MTU+noise.Overhead)

	for {
		data, err := p.conn.ReceiveDatagram(ctx)
		if err != nil {
			return
		}

		kind, packet, err := p.keys.Open(plaintext[:0], data)
		if err != nil {
			p.rxDrops.Add(1)
			s.log.Debug("кадр отброшен", "peer", p.name, "error", err)
			if errors.Is(err, noise.ErrKeyExpired) {
				p.conn.CloseWithError(quic.ApplicationErrorCode(proto.CodeProtocolError), "ключ сессии исчерпан")
				return
			}
			continue
		}

		if p.staleKeys() {
			s.log.Info("пир не обновляет ключи, отключаем", "peer", p.name)
			p.conn.CloseWithError(
				quic.ApplicationErrorCode(proto.CodeProtocolError), "ключи сессии просрочены")
			return
		}

		p.touch()
		if kind == noise.FrameKeepalive {
			continue
		}
		if kind != noise.FrameData {
			continue
		}

		p.rxBytes.Add(uint64(len(packet)))
		s.route(p, frame, packet)
	}
}

// route решает судьбу пакета, пришедшего от клиента.
func (s *Server) route(from *peer, frame, packet []byte) {
	src, ok := ipx.Src(packet)
	if !ok {
		return
	}
	// Антиспуфинг: пир вправе отправлять только со своего выданного адреса.
	// Без этой проверки любой клиент мог бы выдать себя за соседа.
	if src != from.vip {
		from.rxDrops.Add(1)
		s.log.Debug("пакет с чужим адресом отправителя",
			"peer", from.name, "expected", from.vip, "got", src)
		return
	}

	dst, ok := ipx.Dst(packet)
	if !ok {
		return
	}

	// Трафик внутри туннеля между клиентами разворачиваем здесь же,
	// не гоняя пакет через стек ядра.
	if s.cfg.Subnet.Contains(dst) && dst != s.cfg.Address {
		if !s.cfg.AllowPeerToPeer {
			return
		}
		target := s.peerByIP(dst)
		if target == nil || target == from {
			return
		}
		if err := target.send(frame, noise.FrameData, packet); err != nil {
			s.reportSendError(target, len(packet), err)
		}
		return
	}

	// Всё остальное - на адрес сервера или во внешнюю сеть - отдаём ядру.
	if _, err := s.dev.Write(packet); err != nil {
		s.log.Debug("не удалось записать пакет в TUN", "peer", from.name, "error", err)
	}
}

func (s *Server) assignAddress(pc PeerConfig) (addr netip.Addr, pinned bool, err error) {
	if pc.Address.IsValid() {
		if !s.alloc.claim(pc.Address) {
			return netip.Addr{}, false, fmt.Errorf("адрес %s уже занят другим соединением", pc.Address)
		}
		return pc.Address, true, nil
	}

	addr, ok := s.alloc.alloc()
	if !ok {
		return netip.Addr{}, false, fmt.Errorf("пул адресов %s исчерпан", s.cfg.Subnet)
	}
	return addr, false, nil
}

func (s *Server) releaseAddress(addr netip.Addr, _ bool) {
	// Закреплённые адреса тоже освобождаются: claim их занимает, значит
	// повторное подключение должно иметь возможность занять снова.
	s.alloc.release(addr)
}

func (s *Server) addPeer(p *peer) {
	s.mu.Lock()
	s.byKey[p.key] = p
	s.byIP[p.vip] = p
	s.mu.Unlock()
}

// evictByKey снимает с учёта прошлое соединение того же пира и рвёт его.
// Один ключ - одно активное соединение: иначе на два соединения пришёлся бы
// один виртуальный адрес и обратный трафик уходил бы наугад.
func (s *Server) evictByKey(key noise.PublicKey, name string) {
	s.mu.Lock()
	previous := s.byKey[key]
	if previous != nil {
		delete(s.byKey, key)
		delete(s.byIP, previous.vip)
	}
	s.mu.Unlock()

	if previous == nil {
		return
	}

	// Адрес возвращаем в пул здесь же: горутина прошлого соединения увидит,
	// что её запись уже заменена, и повторно освобождать не станет.
	s.alloc.release(previous.vip)
	s.log.Info("вытесняем прошлое соединение пира", "peer", name, "address", previous.vip)
	previous.conn.CloseWithError(
		quic.ApplicationErrorCode(proto.CodeNoError), "подключение вытеснено новым")
}

func (s *Server) removePeer(p *peer) {
	s.mu.Lock()
	// Пир мог быть вытеснен более новым соединением - тогда карты уже
	// указывают на другой объект и трогать их нельзя.
	replaced := s.byKey[p.key] != p
	if !replaced {
		delete(s.byKey, p.key)
		delete(s.byIP, p.vip)
	}
	s.mu.Unlock()

	if !replaced {
		s.releaseAddress(p.vip, p.pinned)
	}
	p.conn.CloseWithError(quic.ApplicationErrorCode(proto.CodeNoError), "")
}

func (s *Server) peerByIP(addr netip.Addr) *peer {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.byIP[addr]
}

// enforceLimits сводит израсходованный трафик в реестр и отключает пиров,
// у которых кончился срок или квота.
//
// Проверка на рукопожатии не спасает от подписки, кончившейся посреди
// сессии: соединение живёт часами, и без периодической проверки доступ
// фактически продлевался бы до ближайшего разрыва связи.
func (s *Server) enforceLimits(ctx context.Context) {
	ticker := time.NewTicker(limitsCheckInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			// Перед остановкой досчитываем расход, иначе трафик последнего
			// интервала пропадёт и подписка окажется недоиспользованной.
			s.accountUsage()
			if err := s.peers.flushUsage(); err != nil {
				s.log.Warn("не удалось сохранить расход трафика", "error", err)
			}
			return

		case now := <-ticker.C:
			s.accountUsage()
			if err := s.peers.flushUsage(); err != nil {
				s.log.Warn("не удалось сохранить расход трафика", "error", err)
			}
			for _, d := range s.peers.denied(now) {
				s.kick(d.key, d.reason)
			}
		}
	}
}

// accountUsage переносит прирост трафика подключённых пиров в реестр.
func (s *Server) accountUsage() {
	s.mu.RLock()
	peers := make([]*peer, 0, len(s.byKey))
	for _, p := range s.byKey {
		peers = append(peers, p)
	}
	s.mu.RUnlock()

	for _, p := range peers {
		if exceeded := s.peers.addUsage(p.key, p.usageDelta()); exceeded {
			s.kick(p.key, "исчерпан лимит трафика")
		}
	}
}

func (s *Server) reportStats(ctx context.Context) {
	ticker := time.NewTicker(statsInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.mu.RLock()
			peers := make([]*peer, 0, len(s.byKey))
			for _, p := range s.byKey {
				peers = append(peers, p)
			}
			s.mu.RUnlock()

			for _, p := range peers {
				s.log.Info("статистика пира",
					"peer", p.name,
					"address", p.vip,
					"rx_bytes", p.rxBytes.Load(),
					"tx_bytes", p.txBytes.Load(),
					"drops", p.rxDrops.Load(),
					"не_влезло", p.oversized.Load(),
					"idle", p.idle().Truncate(time.Second),
				)
			}
		}
	}
}
