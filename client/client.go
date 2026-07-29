// Package client реализует клиентскую половину туннеля: держит QUIC-соединение
// с сервером, проводит рукопожатие Noise и перекладывает пакеты между TUN и сетью.
package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/siorlamerz/lvpn/device"
	"github.com/siorlamerz/lvpn/ipx"
	"github.com/siorlamerz/lvpn/netconf"
	"github.com/siorlamerz/lvpn/noise"
	"github.com/siorlamerz/lvpn/proto"
	"github.com/siorlamerz/lvpn/transport"
)

// maxProbeSize заведомо превышает любой возможный предел датаграммы,
// поэтому запрос такого размера всегда возвращает ошибку с пределом.
const maxProbeSize = 64 << 10

const (
	dialTimeout      = 15 * time.Second
	handshakeTimeout = 10 * time.Second

	minBackoff = time.Second
	maxBackoff = 30 * time.Second
)

// Options - платформенная обвязка ядра.
//
// Оба поля можно не задавать: на Linux ядро само откроет TUN и настроит
// сеть. Встраивая ядро в приложение на другой платформе, передайте готовое
// устройство и, если систему настраивает ОС, netconf.Noop.
type Options struct {
	// Device - готовое туннельное устройство. Пусто - ядро откроет само.
	Device device.Device
	// Network - настройка системной сети. Пусто - платформенная по умолчанию.
	Network netconf.Configurator
	// Logger - журнал. Пусто - журнал отключён.
	Logger *slog.Logger
	// OnState вызывается при каждой смене состояния туннеля. Нужен тем,
	// кто показывает состояние в интерфейсе приложения.
	OnState StateFunc
	// ProtectSocket выводит сокет из-под туннеля до подключения.
	//
	// Обязателен на Android: там VpnService заворачивает в туннель весь
	// трафик приложения, включая его собственный. Без защиты пакеты QUIC
	// ушли бы в туннель, который они же и обслуживают, и подключение
	// не состоялось бы никогда. На платформах, где такой проблемы нет,
	// поле оставляют пустым.
	ProtectSocket func(fd uintptr) error
}

// Client держит состояние подключения. Устройство создаётся один раз после
// первого удачного рукопожатия и переживает переподключения: так при обрыве
// не рушатся маршруты и сокеты приложений.
type Client struct {
	cfg Config
	log *slog.Logger

	opts     Options
	dev      device.Device
	net      netconf.Configurator
	ownedDev bool // устройство открыли мы, значит нам его и закрывать

	status status

	// Предупреждения о настройке не должны повторяться на каждом
	// переподключении: обрыв связи их не делает новее.
	warnedSNI  bool
	warnedMTU  bool
	warnedIPv6 bool
}

// warnOnce пишет предупреждение только при первом срабатывании.
// Все вызовы идут из Run последовательно, поэтому синхронизация не нужна.
func (c *Client) warnOnce(flag *bool, msg string, args ...any) {
	if *flag {
		return
	}
	*flag = true
	c.log.Warn(msg, args...)
}

// New создаёт клиента с платформенными настройками по умолчанию.
func New(cfg Config, log *slog.Logger) *Client {
	return NewWithOptions(cfg, Options{Logger: log})
}

// NewWithOptions создаёт клиента, которому устройство и настройку сети
// задаёт вызывающая сторона. Это точка встраивания ядра в приложение.
func NewWithOptions(cfg Config, opts Options) *Client {
	log := opts.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}

	network := opts.Network
	if network == nil {
		network = defaultConfigurator(log)
	}

	c := &Client{
		cfg:  cfg,
		log:  log,
		opts: opts,
		dev:  opts.Device,
		net:  network,
	}
	c.status.onState = opts.OnState
	return c
}

// Status возвращает снимок состояния туннеля. Безопасен для вызова
// из любой горутины в любой момент, в том числе до запуска.
func (c *Client) Status() Status {
	s := c.status.snapshot()
	s.Server = c.cfg.Server
	return s
}

// Run подключается к серверу и держит туннель, переподключаясь при обрывах,
// пока не отменят контекст.
func (c *Client) Run(ctx context.Context) error {
	defer c.cleanup()

	backoff := minBackoff
	for {
		start := time.Now()
		c.status.set(StateConnecting, "")
		err := c.runSession(ctx)

		if ctx.Err() != nil {
			c.status.set(StateStopped, "")
			return nil
		}
		if errors.Is(err, errAuthRejected) {
			// Сервер нас не признал - повторять бессмысленно, ключ не изменится.
			c.status.set(StateStopped, err.Error())
			return err
		}
		c.log.Warn("сессия завершена", "error", err, "uptime", time.Since(start).Truncate(time.Second))

		// Долгая сессия означает, что настройки верные и обрыв случайный,
		// поэтому отсчёт паузы начинаем заново.
		if time.Since(start) > time.Minute {
			backoff = minBackoff
		}

		c.status.set(StateReconnecting, errorText(err))

		c.log.Info("переподключение", "через", backoff)
		select {
		case <-ctx.Done():
			c.status.set(StateStopped, "")
			return nil
		case <-time.After(backoff):
		}

		backoff = min(backoff*2, maxBackoff)
	}
}

// errAuthRejected отделяет отказ по ключу от временных сетевых ошибок.
var errAuthRejected = errors.New("client: сервер отклонил ключ")

// errorText приводит ошибку к строке, годной для показа пользователю.
func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// session - состояние одного установленного туннеля.
type session struct {
	conn    *quic.Conn
	stream  *quic.Stream
	keys    *noise.Keyring
	control *proto.ControlChannel
	mtu     int

	// acks доставляет подтверждения ротации из controlLoop в rekeyLoop.
	acks chan rekeyAck

	// chainKey и epoch трогает только rekeyLoop, поэтому блокировка не нужна.
	chainKey [32]byte
	epoch    uint8
}

// rekeyAck - ответ сервера на запрос ротации.
type rekeyAck struct {
	epoch     uint8
	ephemeral noise.PublicKey
}

func (c *Client) runSession(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	dialCtx, dialCancel := context.WithTimeout(ctx, dialTimeout)
	defer dialCancel()

	tlsConf := transport.ClientTLS(c.cfg.serverName())
	if tlsConf.ServerName == "" {
		c.warnOnce(&c.warnedSNI, "подключение по IP: ClientHello уйдёт без SNI, "+
			"что само по себе выделяет трафик - задайте sni в конфиге")
	}

	conn, err := c.dial(dialCtx, tlsConf)
	if err != nil {
		return fmt.Errorf("client: подключение к %s: %w", c.cfg.Server, err)
	}
	defer conn.CloseWithError(quic.ApplicationErrorCode(proto.CodeNoError), "")

	sess, cfg, err := c.handshake(ctx, conn)
	if err != nil {
		return err
	}
	defer sess.stream.Close()

	// Сервер называет желаемый MTU, но пролезет ли он - знает только путь.
	cfg.MTU = c.effectiveMTU(conn, cfg.MTU)

	if err := c.applyConfig(cfg, conn.RemoteAddr()); err != nil {
		return err
	}

	c.status.setTunnel(c.dev.Name(), cfg.Address, cfg.MTU)
	c.status.set(StateConnected, "")

	c.log.Info("туннель поднят",
		"interface", c.dev.Name(),
		"address", cfg.Address,
		"server", conn.RemoteAddr(),
		"mtu", cfg.MTU,
	)

	// Чтение из устройства могло остаться просроченным после прошлой сессии.
	if err := c.dev.SetReadDeadline(time.Time{}); err != nil && !errors.Is(err, device.ErrDeadlineUnsupported) {
		return fmt.Errorf("client: сброс дедлайна устройства: %w", err)
	}

	const loops = 5
	done := make(chan error, loops)
	go func() { done <- c.tunLoop(ctx, sess) }()
	go func() { done <- c.datagramLoop(ctx, sess) }()
	go func() { done <- c.keepaliveLoop(ctx, sess, cfg.KeepaliveSeconds) }()
	go func() { done <- c.controlLoop(ctx, sess) }()
	go func() { done <- c.rekeyLoop(ctx, sess) }()

	err = <-done
	cancel()
	// ReceiveDatagram и таймеры снимаются отменой контекста,
	// управляющий поток - своим дедлайном.
	// Просроченный дедлайн выбивает цикл чтения из блокирующего Read.
	// Если устройство дедлайнов не умеет, цикл завершится при закрытии.
	_ = c.dev.SetReadDeadline(time.Now())
	_ = sess.stream.SetDeadline(time.Now())
	for i := 1; i < loops; i++ {
		<-done
	}

	return err
}

// dial устанавливает QUIC-соединение с сервером.
//
// Без защиты сокета всё сводится к DialAddr. Если же защита нужна, сокет
// приходится создавать самим: quic-go делает это внутри, и добраться до
// дескриптора после было бы уже поздно.
func (c *Client) dial(ctx context.Context, tlsConf *tls.Config) (*quic.Conn, error) {
	if c.opts.ProtectSocket == nil {
		return quic.DialAddr(ctx, c.cfg.Server, tlsConf, transport.QUICConfig())
	}

	remote, err := net.ResolveUDPAddr("udp", c.cfg.Server)
	if err != nil {
		return nil, fmt.Errorf("разбор адреса сервера: %w", err)
	}

	// Слушаем на произвольном порту: адрес назначения задаётся при Dial.
	local, err := net.ListenUDP("udp", &net.UDPAddr{})
	if err != nil {
		return nil, fmt.Errorf("создание сокета: %w", err)
	}

	if err := protectConn(local, c.opts.ProtectSocket); err != nil {
		local.Close()
		return nil, err
	}

	conn, err := quic.Dial(ctx, local, remote, tlsConf, transport.QUICConfig())
	if err != nil {
		local.Close()
		return nil, err
	}
	return conn, nil
}

// protectConn достаёт дескриптор сокета и отдаёт его приложению.
func protectConn(conn *net.UDPConn, protect func(uintptr) error) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return fmt.Errorf("доступ к дескриптору сокета: %w", err)
	}

	var protectErr error
	if err := raw.Control(func(fd uintptr) { protectErr = protect(fd) }); err != nil {
		return fmt.Errorf("доступ к дескриптору сокета: %w", err)
	}
	if protectErr != nil {
		return fmt.Errorf("защита сокета: %w", protectErr)
	}
	return nil
}

func (c *Client) handshake(ctx context.Context, conn *quic.Conn) (*session, proto.HandshakeResponse, error) {
	var cfg proto.HandshakeResponse

	hsCtx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()

	// Поток живёт до конца сессии: после рукопожатия по нему идут ротации.
	stream, err := conn.OpenStreamSync(hsCtx)
	if err != nil {
		return nil, cfg, fmt.Errorf("client: открытие управляющего потока: %w", err)
	}

	deadline, _ := hsCtx.Deadline()
	_ = stream.SetDeadline(deadline)

	initiator := noise.NewInitiator(c.cfg.PrivateKey, c.cfg.ServerKey, proto.Prologue)

	request, err := proto.EncodeJSON(proto.HandshakeRequest{
		Version:   proto.Version,
		Name:      c.cfg.Name,
		Timestamp: time.Now().Unix(),
	})
	if err != nil {
		return nil, cfg, err
	}

	msg1, err := initiator.WriteMessage1(request)
	if err != nil {
		return nil, cfg, fmt.Errorf("client: формирование рукопожатия: %w", err)
	}
	if err := proto.WriteFrame(stream, msg1); err != nil {
		return nil, cfg, err
	}

	msg2, err := proto.ReadFrame(stream)
	if err != nil {
		// Сервер, отвергнувший ключ, закрывает соединение вместо ответа.
		if code, ok := applicationErrorCode(err); ok && code == proto.CodeAuthFailed {
			return nil, cfg, fmt.Errorf("%w: проверьте, что публичный ключ клиента добавлен в peers на сервере", errAuthRejected)
		}
		return nil, cfg, fmt.Errorf("client: ответ на рукопожатие: %w", err)
	}

	payload, epoch, err := initiator.ReadMessage2(msg2)
	if err != nil {
		return nil, cfg, fmt.Errorf("client: %w (не тот server_key?)", err)
	}
	if err := proto.DecodeJSON(payload, &cfg); err != nil {
		return nil, cfg, err
	}
	if cfg.Version != proto.Version {
		return nil, cfg, fmt.Errorf("client: сервер говорит на версии %d, мы на %d", cfg.Version, proto.Version)
	}
	if !cfg.Address.IsValid() {
		return nil, cfg, fmt.Errorf("client: сервер не выдал адрес")
	}
	if cfg.MTU <= 0 {
		return nil, cfg, fmt.Errorf("client: сервер прислал некорректный MTU %d", cfg.MTU)
	}

	// Клиент - инициатор рукопожатия, отсюда направление ключей.
	dataSend, dataRecv := epoch.DataKeys(true)
	dataSession, err := noise.NewSession(dataSend, dataRecv, epoch.Index)
	if err != nil {
		return nil, cfg, err
	}

	// Ключи управляющего канала на всю жизнь соединения не меняются.
	// Ротация нужна дата-плейну, где счёт кадров идёт на миллионы, а по
	// управляющему каналу за сессию проходят единицы сообщений, и все они
	// несут лишь эфемерные публичные ключи, которые и так не секрет.
	ctrlSend, ctrlRecv := epoch.ControlKeys(true)
	ctrlSession, err := noise.NewSession(ctrlSend, ctrlRecv, 0)
	if err != nil {
		return nil, cfg, err
	}

	// Дедлайн рукопожатия снимаем: дальше поток живёт до конца сессии.
	if err := stream.SetDeadline(time.Time{}); err != nil {
		return nil, cfg, fmt.Errorf("client: сброс дедлайна потока: %w", err)
	}

	return &session{
		conn:     conn,
		stream:   stream,
		keys:     noise.NewKeyring(dataSession),
		control:  proto.NewControlChannel(stream, ctrlSession),
		mtu:      cfg.MTU,
		acks:     make(chan rekeyAck, 1),
		chainKey: epoch.Next,
		epoch:    epoch.Index,
	}, cfg, nil
}

// applyConfig открывает устройство при первом подключении и приводит
// системную сеть в соответствие с тем, что выдал сервер.
func (c *Client) applyConfig(cfg proto.HandshakeResponse, serverAddr net.Addr) error {
	if c.dev == nil {
		dev, err := openDevice(c.cfg.TunName, cfg.MTU)
		if err != nil {
			return err
		}
		c.dev = dev
		c.ownedDev = true
	}

	settings := netconf.Settings{
		Interface:  c.dev.Name(),
		Address:    cfg.Address,
		MTU:        cfg.MTU,
		DNS:        c.cfg.resolvers(cfg.DNS),
		FullTunnel: c.cfg.FullTunnel,
		BlockIPv6:  !c.cfg.KeepIPv6,
	}

	routes := append(append([]netip.Prefix{}, cfg.Routes...), c.cfg.Routes...)
	for _, route := range routes {
		// Маршрут по умолчанию нельзя добавить как обычный: он столкнётся
		// с системным, и ядро молча откажет. Трактуем его как просьбу
		// поднять полный туннель - тем же приёмом, что и флаг -full-tunnel.
		if route.Bits() == 0 {
			if !route.Addr().Is4() {
				c.log.Warn("маршрут по умолчанию для IPv6 не поддерживается", "route", route)
				continue
			}
			settings.FullTunnel = true
			continue
		}
		settings.Routes = append(settings.Routes, route)
	}

	if settings.FullTunnel {
		ip, err := serverIP(serverAddr)
		if err != nil {
			return err
		}
		settings.ServerIP = ip

		if c.cfg.KeepIPv6 {
			c.warnOnce(&c.warnedIPv6,
				"IPv6 оставлен включённым при полном туннеле: этот трафик пойдёт "+
					"мимо туннеля с настоящим адресом (keep_ipv6)")
		}
	}

	if len(cfg.DNS) > 0 && len(settings.DNS) == 0 {
		c.log.Info("резолверы сервера проигнорированы (keep_system_dns)", "dns", cfg.DNS)
	}

	return c.net.Apply(settings)
}

// effectiveMTU выясняет, какой внутренний пакет реально пролезает.
//
// Предел зависит не только от пути, но и от QUIC: до определения MTU пути
// quic-go шлёт пакеты по 1280 байт, и внутренний пакет крупнее ~1227 не
// поместится, даже если путь держит 1500. Настроить интерфейс по желаемому
// значению значило бы получить молчаливую поломку: мелкий трафик ходит,
// крупный пропадает.
//
// Заведомо огромная датаграмма гарантированно не проходит проверку размера,
// поэтому предел возвращается ошибкой - в сеть при этом ничего не уходит.
func (c *Client) effectiveMTU(conn *quic.Conn, want int) int {
	err := conn.SendDatagram(make([]byte, maxProbeSize))
	if err == nil {
		// Предел выше 64 КБ - такого не бывает, но полагаться на удачу незачем.
		return want
	}

	var tooLarge *quic.DatagramTooLargeError
	if !errors.As(err, &tooLarge) {
		c.log.Debug("не удалось измерить предел датаграмм", "error", err)
		return want
	}

	fits := int(tooLarge.MaxDatagramPayloadSize) - noise.Overhead
	if fits <= 0 {
		return want
	}
	if fits >= want {
		return want
	}

	// Понижаем только у себя: MTU интерфейса определяет MSS, который клиент
	// анонсирует в TCP, поэтому удалённая сторона тоже начнёт слать пакеты
	// поменьше - обратное направление чинится вместе с прямым.
	c.warnOnce(&c.warnedMTU,
		"MTU уменьшен под фактический предел пути; "+
			"если так каждый раз, пропишите это значение в mtu на сервере",
		"сервер_предложил", want, "применено", fits)
	return fits
}

// serverIP достаёт адрес сервера из адреса QUIC-соединения.
func serverIP(addr net.Addr) (netip.Addr, error) {
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok {
		return netip.Addr{}, fmt.Errorf("client: неожиданный тип адреса сервера %T", addr)
	}
	ip, ok := netip.AddrFromSlice(udpAddr.IP)
	if !ok {
		return netip.Addr{}, fmt.Errorf("client: не удалось разобрать адрес сервера %s", udpAddr)
	}
	return ip.Unmap(), nil
}

// tunLoop шифрует и отправляет пакеты, которые ядро положило в туннель.
func (c *Client) tunLoop(ctx context.Context, s *session) error {
	buf := make([]byte, s.mtu)
	frame := make([]byte, 0, s.mtu+noise.Overhead)

	for {
		n, err := c.dev.Read(buf)
		if err != nil {
			if ctx.Err() != nil {
				return context.Canceled
			}
			return fmt.Errorf("client: чтение из TUN: %w", err)
		}
		if ipx.Version(buf[:n]) == 0 {
			continue
		}

		out, err := s.keys.Seal(frame[:0], noise.FrameData, buf[:n])
		if err != nil {
			return err
		}
		if err := s.conn.SendDatagram(out); err == nil {
			c.status.tx.Add(uint64(n))
		} else {
			var tooLarge *quic.DatagramTooLargeError
			if errors.As(err, &tooLarge) {
				// MTU туннеля выше того, что реально держит путь. Сам пакет
				// роняем, как поступил бы маршрутизатор, но молчать об этом
				// нельзя: снаружи это выглядит как «интернет не работает» -
				// мелкие пакеты ходят, крупные пропадают. Предупреждаем один
				// раз, чтобы не залить журнал на каждом пакете.
				maxInner := int(tooLarge.MaxDatagramPayloadSize) - noise.Overhead
				c.warnOnce(&c.warnedMTU,
					"пакеты не помещаются в туннель: MTU слишком велик - "+
						"мелкий трафик пройдёт, крупный будет теряться; "+
						"уменьшите mtu в конфигурации сервера",
					"mtu", s.mtu, "подходит", maxInner)
				continue
			}
			return fmt.Errorf("client: отправка датаграммы: %w", err)
		}
	}
}

// datagramLoop расшифровывает пакеты от сервера и отдаёт их ядру.
func (c *Client) datagramLoop(ctx context.Context, s *session) error {
	plaintext := make([]byte, 0, s.mtu)

	for {
		data, err := s.conn.ReceiveDatagram(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return context.Canceled
			}
			return fmt.Errorf("client: приём датаграммы: %w", err)
		}

		kind, packet, err := s.keys.Open(plaintext[:0], data)
		if err != nil {
			if errors.Is(err, noise.ErrKeyExpired) {
				return err
			}
			c.log.Debug("кадр отброшен", "error", err)
			continue
		}
		if kind != noise.FrameData {
			continue
		}
		c.status.rx.Add(uint64(len(packet)))
		if _, err := c.dev.Write(packet); err != nil {
			c.log.Debug("не удалось записать пакет в TUN", "error", err)
		}
	}
}

// keepaliveLoop гоняет пустые кадры по дата-плейну. QUIC держит соединение
// своими PING-кадрами, но они не проверяют, что путь для датаграмм жив;
// эти кадры заодно обновляют «последнюю активность» пира на сервере.
func (c *Client) keepaliveLoop(ctx context.Context, s *session, seconds int) error {
	if seconds <= 0 {
		seconds = int(transport.KeepAlivePeriod / time.Second)
	}

	ticker := time.NewTicker(time.Duration(seconds) * time.Second)
	defer ticker.Stop()

	frame := make([]byte, 0, noise.Overhead)
	for {
		select {
		case <-ctx.Done():
			return context.Canceled
		case <-ticker.C:
			out, err := s.keys.Seal(frame[:0], noise.FrameKeepalive, nil)
			if err != nil {
				return err
			}
			if err := s.conn.SendDatagram(out); err != nil {
				return fmt.Errorf("client: отправка keepalive: %w", err)
			}
		}
	}
}

// controlLoop читает управляющий поток. Единственный читатель потока:
// он же разбирает подтверждения ротации и передаёт их rekeyLoop.
func (c *Client) controlLoop(ctx context.Context, s *session) error {
	for {
		kind, payload, err := s.control.Receive()
		if err != nil {
			if ctx.Err() != nil {
				return context.Canceled
			}
			return fmt.Errorf("client: управляющий поток: %w", err)
		}

		if kind != noise.FrameRekeyAck {
			c.log.Debug("неожиданное управляющее сообщение", "kind", kind)
			continue
		}

		epoch, ephemeral, err := proto.DecodeRekey(payload)
		if err != nil {
			return fmt.Errorf("client: %w", err)
		}
		ack := rekeyAck{epoch: epoch}
		copy(ack.ephemeral[:], ephemeral)

		select {
		case s.acks <- ack:
		case <-ctx.Done():
			return context.Canceled
		default:
			// Никто не ждёт подтверждения - значит его не запрашивали.
			c.log.Debug("подтверждение ротации без запроса", "epoch", epoch)
		}
	}
}

// rekeyLoop раз в период обновляет ключи дата-плейна.
// Единственный писатель в управляющий поток на стороне клиента.
func (c *Client) rekeyLoop(ctx context.Context, s *session) error {
	ticker := time.NewTicker(noise.RekeyAfterTime)
	defer ticker.Stop()

	// Порог по объёму проверяем чаще таймера: на плотном трафике поколение
	// вырабатывает ресурс задолго до истечения времени.
	volume := time.NewTicker(noise.RekeyAfterTime / 10)
	defer volume.Stop()

	for {
		select {
		case <-ctx.Done():
			return context.Canceled
		case <-ticker.C:
		case <-volume.C:
			if s.keys.SentFrames() < noise.RekeyAfterFrames {
				continue
			}
		}

		if err := c.rekey(ctx, s); err != nil {
			// Без ротации сессия обречена: сервер оборвёт её по истечении
			// срока жизни поколения. Рвём сами - переподключение дешевле.
			return fmt.Errorf("client: ротация ключей: %w", err)
		}
	}
}

// rekey проводит одну ротацию: обмен эфемерными ключами и переключение.
//
// Порядок шагов важен. Сервер начинает принимать новое поколение сразу
// после ответа, но продолжает шифровать старым; клиент переключает отправку
// только получив ответ и подтверждает это отдельным сообщением. Так ни одна
// сторона не начинает шифровать поколением, которого другая ещё не знает.
func (c *Client) rekey(ctx context.Context, s *session) error {
	exchange, err := noise.NewRekeyExchange()
	if err != nil {
		return err
	}

	next := (s.epoch + 1) % noise.MaxEpochs
	request, err := proto.EncodeRekey(next, exchange.Public[:])
	if err != nil {
		return err
	}
	if err := s.control.Send(noise.FrameRekeyInit, request); err != nil {
		return err
	}

	var ack rekeyAck
	select {
	case <-ctx.Done():
		return context.Canceled
	case ack = <-s.acks:
	case <-time.After(handshakeTimeout):
		return fmt.Errorf("сервер не ответил на запрос ротации")
	}
	if ack.epoch != next {
		return fmt.Errorf("сервер ответил про поколение %d вместо %d", ack.epoch, next)
	}

	shared, err := exchange.Shared(ack.ephemeral)
	if err != nil {
		return err
	}

	epoch := noise.Ratchet(s.chainKey, shared, next)
	send, recv := epoch.DataKeys(true)
	newSession, err := noise.NewSession(send, recv, epoch.Index)
	if err != nil {
		return err
	}

	s.keys.Accept(newSession)
	if err := s.keys.UseForSending(epoch.Index); err != nil {
		return err
	}
	if err := s.control.Send(noise.FrameRekeyDone, proto.EncodeRekeyDone(epoch.Index)); err != nil {
		return err
	}

	s.chainKey = epoch.Next
	s.epoch = epoch.Index
	c.log.Debug("ключи сессии обновлены", "epoch", epoch.Index)
	return nil
}

func (c *Client) cleanup() {
	if err := c.net.Close(); err != nil {
		c.log.Debug("не удалось вернуть системные настройки", "error", err)
	}
	// Устройство, полученное снаружи, закрывает тот, кто его дал:
	// приложение могло получить дескриптор от системы и распорядиться им
	// иначе, чем простым закрытием.
	if c.dev != nil && c.ownedDev {
		_ = c.dev.Close()
	}
}

// applicationErrorCode достаёт код, с которым удалённая сторона закрыла соединение.
func applicationErrorCode(err error) (uint64, bool) {
	var appErr *quic.ApplicationError
	if errors.As(err, &appErr) {
		return uint64(appErr.ErrorCode), true
	}
	return 0, false
}
