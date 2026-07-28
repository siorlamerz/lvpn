package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/siorlamerz/lvpn/noise"
	"github.com/siorlamerz/lvpn/proto"
	"github.com/siorlamerz/lvpn/transport"
)

// Эти тесты поднимают настоящий QUIC-сервер и настоящих клиентов, минуя
// только создание TUN-интерфейса: оно требует root, а вся остальная цепочка
// (TLS, рукопожатие Noise, выдача адресов, дата-плейн) работает как в бою.
// Пакеты между клиентами сервер разворачивает у себя, ядра не касаясь,
// поэтому отсутствие интерфейса на маршрут не влияет.

func startTestServer(t *testing.T, cfg Config) (*Server, string) {
	t.Helper()

	// Хранилище пиров уводим во временный каталог: тесты не должны
	// трогать состояние настоящего демона в /var/lib.
	if cfg.PeerStorePath == "" {
		cfg.PeerStorePath = filepath.Join(t.TempDir(), "peers.json")
	}
	if err := cfg.normalize(); err != nil {
		t.Fatalf("конфиг: %v", err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv, err := New(cfg, "", log)
	if err != nil {
		t.Fatalf("создание сервера: %v", err)
	}

	tlsConf, err := transport.ServerTLS(cfg.TLSServerName)
	if err != nil {
		t.Fatalf("TLS: %v", err)
	}
	listener, err := quic.ListenAddr("127.0.0.1:0", tlsConf, transport.QUICConfig())
	if err != nil {
		t.Fatalf("прослушивание: %v", err)
	}
	srv.listen = listener

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		_ = listener.Close()
	})

	go func() {
		for {
			conn, err := listener.Accept(ctx)
			if err != nil {
				return
			}
			go srv.handleConn(ctx, conn)
		}
	}()

	return srv, listener.Addr().String()
}

// testClient - минимальный клиент: ровно то, что делает internal/client,
// но без интерфейса и циклов пересылки.
type testClient struct {
	conn    *quic.Conn
	keys    *noise.Keyring
	control *proto.ControlChannel
	config  proto.HandshakeResponse

	chainKey [32]byte
	epoch    uint8
}

func dialTestClient(t *testing.T, addr string, priv noise.PrivateKey, serverPub noise.PublicKey) (*testClient, error) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, err := quic.DialAddr(ctx, addr, transport.ClientTLS("localhost"), transport.QUICConfig())
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { conn.CloseWithError(0, "") })

	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { _ = stream.Close() })
	_ = stream.SetDeadline(time.Now().Add(5 * time.Second))

	initiator := noise.NewInitiator(priv, serverPub, proto.Prologue)
	request, err := proto.EncodeJSON(proto.HandshakeRequest{
		Version:   proto.Version,
		Name:      "test",
		Timestamp: time.Now().Unix(),
	})
	if err != nil {
		return nil, err
	}

	msg1, err := initiator.WriteMessage1(request)
	if err != nil {
		return nil, err
	}
	if err := proto.WriteFrame(stream, msg1); err != nil {
		return nil, err
	}

	msg2, err := proto.ReadFrame(stream)
	if err != nil {
		return nil, err
	}

	payload, epoch, err := initiator.ReadMessage2(msg2)
	if err != nil {
		return nil, err
	}

	var cfg proto.HandshakeResponse
	if err := proto.DecodeJSON(payload, &cfg); err != nil {
		return nil, err
	}

	dataSend, dataRecv := epoch.DataKeys(true)
	dataSession, err := noise.NewSession(dataSend, dataRecv, epoch.Index)
	if err != nil {
		return nil, err
	}
	ctrlSend, ctrlRecv := epoch.ControlKeys(true)
	ctrlSession, err := noise.NewSession(ctrlSend, ctrlRecv, 0)
	if err != nil {
		return nil, err
	}
	if err := stream.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}

	return &testClient{
		conn:     conn,
		keys:     noise.NewKeyring(dataSession),
		control:  proto.NewControlChannel(stream, ctrlSession),
		config:   cfg,
		chainKey: epoch.Next,
		epoch:    epoch.Index,
	}, nil
}

// send шифрует и отправляет один пакет.
func (c *testClient) send(kind byte, packet []byte) error {
	frame, err := c.keys.Seal(nil, kind, packet)
	if err != nil {
		return err
	}
	return c.conn.SendDatagram(frame)
}

// rekey проводит ротацию ключей - тот же обмен, что делает боевой клиент.
func (c *testClient) rekey() error {
	exchange, err := noise.NewRekeyExchange()
	if err != nil {
		return err
	}

	next := (c.epoch + 1) % noise.MaxEpochs
	request, err := proto.EncodeRekey(next, exchange.Public[:])
	if err != nil {
		return err
	}
	if err := c.control.Send(noise.FrameRekeyInit, request); err != nil {
		return err
	}

	kind, payload, err := c.control.Receive()
	if err != nil {
		return err
	}
	if kind != noise.FrameRekeyAck {
		return fmt.Errorf("вместо подтверждения пришёл кадр %d", kind)
	}

	gotEpoch, ephemeral, err := proto.DecodeRekey(payload)
	if err != nil {
		return err
	}
	if gotEpoch != next {
		return fmt.Errorf("сервер ответил про поколение %d вместо %d", gotEpoch, next)
	}

	var serverEphemeral noise.PublicKey
	copy(serverEphemeral[:], ephemeral)
	shared, err := exchange.Shared(serverEphemeral)
	if err != nil {
		return err
	}

	epoch := noise.Ratchet(c.chainKey, shared, next)
	send, recv := epoch.DataKeys(true)
	session, err := noise.NewSession(send, recv, epoch.Index)
	if err != nil {
		return err
	}

	c.keys.Accept(session)
	if err := c.keys.UseForSending(epoch.Index); err != nil {
		return err
	}
	if err := c.control.Send(noise.FrameRekeyDone, proto.EncodeRekeyDone(epoch.Index)); err != nil {
		return err
	}

	c.chainKey = epoch.Next
	c.epoch = epoch.Index
	return nil
}

// receive ждёт пакет не дольше указанного времени.
func (c *testClient) receive(timeout time.Duration) (byte, []byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	data, err := c.conn.ReceiveDatagram(ctx)
	if err != nil {
		return 0, nil, err
	}
	return c.keys.Open(nil, data)
}

// ipv4Packet собирает пакет с нужными адресами - содержимое не важно,
// сервер смотрит только на заголовок.
func ipv4Packet(src, dst netip.Addr, body string) []byte {
	pkt := make([]byte, 20, 20+len(body))
	pkt[0] = 4<<4 | 5
	s, d := src.As4(), dst.As4()
	copy(pkt[12:16], s[:])
	copy(pkt[16:20], d[:])
	return append(pkt, body...)
}

// twoPeerConfig готовит сервер с двумя закреплёнными за клиентами адресами.
func twoPeerConfig(t *testing.T) (cfg Config, aPriv, bPriv noise.PrivateKey) {
	t.Helper()

	serverPriv, _, err := noise.GenerateKey()
	if err != nil {
		t.Fatalf("ключ сервера: %v", err)
	}
	aPriv, aPub, err := noise.GenerateKey()
	if err != nil {
		t.Fatalf("ключ клиента A: %v", err)
	}
	bPriv, bPub, err := noise.GenerateKey()
	if err != nil {
		t.Fatalf("ключ клиента B: %v", err)
	}

	cfg = Config{
		PrivateKey:      serverPriv,
		Subnet:          netip.MustParsePrefix("10.9.0.0/24"),
		AllowPeerToPeer: true,
		Peers: []PeerConfig{
			{Name: "a", PublicKey: aPub, Address: netip.MustParseAddr("10.9.0.10")},
			{Name: "b", PublicKey: bPub, Address: netip.MustParseAddr("10.9.0.11")},
		},
	}
	return cfg, aPriv, bPriv
}

func TestHandshakeIssuesConfiguredAddress(t *testing.T) {
	cfg, aPriv, _ := twoPeerConfig(t)
	srv, addr := startTestServer(t, cfg)

	client, err := dialTestClient(t, addr, aPriv, srv.PublicKey())
	if err != nil {
		t.Fatalf("подключение: %v", err)
	}

	if got := client.config.Address; got.String() != "10.9.0.10/24" {
		t.Fatalf("выдан адрес %s, ожидался 10.9.0.10/24", got)
	}
	if client.config.Server != netip.MustParseAddr("10.9.0.1") {
		t.Fatalf("адрес сервера %s", client.config.Server)
	}
	if client.config.MTU != DefaultMTU {
		t.Fatalf("MTU %d", client.config.MTU)
	}
}

func TestHandshakeRejectsKeyOutsideAllowList(t *testing.T) {
	cfg, _, _ := twoPeerConfig(t)
	srv, addr := startTestServer(t, cfg)

	strangerPriv, _, err := noise.GenerateKey()
	if err != nil {
		t.Fatalf("генерация ключа: %v", err)
	}

	if _, err := dialTestClient(t, addr, strangerPriv, srv.PublicKey()); err == nil {
		t.Fatal("клиент вне списка доступа подключился")
	}
}

func TestHandshakeRejectsWrongServerKey(t *testing.T) {
	cfg, aPriv, _ := twoPeerConfig(t)
	_, addr := startTestServer(t, cfg)

	_, impostorPub, err := noise.GenerateKey()
	if err != nil {
		t.Fatalf("генерация ключа: %v", err)
	}

	if _, err := dialTestClient(t, addr, aPriv, impostorPub); err == nil {
		t.Fatal("клиент подключился, считая сервером чужой ключ")
	}
}

func TestPeerToPeerForwarding(t *testing.T) {
	cfg, aPriv, bPriv := twoPeerConfig(t)
	srv, addr := startTestServer(t, cfg)

	alice, err := dialTestClient(t, addr, aPriv, srv.PublicKey())
	if err != nil {
		t.Fatalf("подключение A: %v", err)
	}
	bob, err := dialTestClient(t, addr, bPriv, srv.PublicKey())
	if err != nil {
		t.Fatalf("подключение B: %v", err)
	}

	waitForPeers(t, srv, 2)

	packet := ipv4Packet(alice.config.Address.Addr(), bob.config.Address.Addr(), "привет от A")
	if err := alice.send(noise.FrameData, packet); err != nil {
		t.Fatalf("отправка: %v", err)
	}

	kind, got, err := bob.receive(3 * time.Second)
	if err != nil {
		t.Fatalf("B не получил пакет: %v", err)
	}
	if kind != noise.FrameData {
		t.Fatalf("тип кадра %d", kind)
	}
	if string(got[20:]) != "привет от A" {
		t.Fatalf("тело пакета %q", got[20:])
	}
}

func TestServerDropsSpoofedSourceAddress(t *testing.T) {
	cfg, aPriv, bPriv := twoPeerConfig(t)
	srv, addr := startTestServer(t, cfg)

	alice, err := dialTestClient(t, addr, aPriv, srv.PublicKey())
	if err != nil {
		t.Fatalf("подключение A: %v", err)
	}
	bob, err := dialTestClient(t, addr, bPriv, srv.PublicKey())
	if err != nil {
		t.Fatalf("подключение B: %v", err)
	}

	waitForPeers(t, srv, 2)

	// A выдаёт себя за сервер, отправляя пакет с чужим адресом отправителя.
	spoofed := ipv4Packet(netip.MustParseAddr("10.9.0.1"), bob.config.Address.Addr(), "подделка")
	if err := alice.send(noise.FrameData, spoofed); err != nil {
		t.Fatalf("отправка: %v", err)
	}

	// Затем - честный пакет. Если до B доедет только он, подделку отбросили.
	honest := ipv4Packet(alice.config.Address.Addr(), bob.config.Address.Addr(), "честный")
	if err := alice.send(noise.FrameData, honest); err != nil {
		t.Fatalf("отправка: %v", err)
	}

	_, got, err := bob.receive(3 * time.Second)
	if err != nil {
		t.Fatalf("B не получил пакет: %v", err)
	}
	if string(got[20:]) != "честный" {
		t.Fatalf("B получил %q - подделка прошла антиспуфинг", got[20:])
	}
}

func TestPeerToPeerBlockedWhenDisabled(t *testing.T) {
	cfg, aPriv, bPriv := twoPeerConfig(t)
	cfg.AllowPeerToPeer = false
	srv, addr := startTestServer(t, cfg)

	alice, err := dialTestClient(t, addr, aPriv, srv.PublicKey())
	if err != nil {
		t.Fatalf("подключение A: %v", err)
	}
	bob, err := dialTestClient(t, addr, bPriv, srv.PublicKey())
	if err != nil {
		t.Fatalf("подключение B: %v", err)
	}

	waitForPeers(t, srv, 2)

	packet := ipv4Packet(alice.config.Address.Addr(), bob.config.Address.Addr(), "не должно дойти")
	if err := alice.send(noise.FrameData, packet); err != nil {
		t.Fatalf("отправка: %v", err)
	}

	if _, _, err := bob.receive(time.Second); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("пакет между клиентами прошёл при выключенном allow_peer_to_peer (err=%v)", err)
	}
}

func TestSecondConnectionEvictsFirst(t *testing.T) {
	cfg, aPriv, _ := twoPeerConfig(t)
	srv, addr := startTestServer(t, cfg)

	first, err := dialTestClient(t, addr, aPriv, srv.PublicKey())
	if err != nil {
		t.Fatalf("первое подключение: %v", err)
	}
	waitForPeers(t, srv, 1)

	// Один ключ - одно соединение, иначе на два соединения был бы один
	// виртуальный адрес и трафик уходил бы наугад.
	if _, err := dialTestClient(t, addr, aPriv, srv.PublicKey()); err != nil {
		t.Fatalf("повторное подключение: %v", err)
	}

	if _, _, err := first.receive(3 * time.Second); err == nil {
		t.Fatal("первое соединение осталось живым")
	}
	waitForPeers(t, srv, 1)
}

func TestRekeyKeepsTrafficFlowing(t *testing.T) {
	cfg, aPriv, bPriv := twoPeerConfig(t)
	srv, addr := startTestServer(t, cfg)

	alice, err := dialTestClient(t, addr, aPriv, srv.PublicKey())
	if err != nil {
		t.Fatalf("подключение A: %v", err)
	}
	bob, err := dialTestClient(t, addr, bPriv, srv.PublicKey())
	if err != nil {
		t.Fatalf("подключение B: %v", err)
	}

	waitForPeers(t, srv, 2)

	// Несколько ротаций подряд: заодно проверяем, что номер поколения
	// корректно ходит по кругу и связка ключей не переполняется.
	for round := range 5 {
		if err := alice.rekey(); err != nil {
			t.Fatalf("ротация %d: %v", round, err)
		}

		body := fmt.Sprintf("пакет после ротации %d", round)
		packet := ipv4Packet(alice.config.Address.Addr(), bob.config.Address.Addr(), body)
		if err := alice.send(noise.FrameData, packet); err != nil {
			t.Fatalf("отправка после ротации %d: %v", round, err)
		}

		_, got, err := bob.receive(3 * time.Second)
		if err != nil {
			t.Fatalf("B не получил пакет после ротации %d: %v", round, err)
		}
		if string(got[20:]) != body {
			t.Fatalf("после ротации %d получено %q", round, got[20:])
		}
	}

	if alice.epoch == 0 {
		t.Fatal("поколение ключей не сменилось")
	}
}

func TestRekeyedServerReachesClient(t *testing.T) {
	cfg, aPriv, bPriv := twoPeerConfig(t)
	srv, addr := startTestServer(t, cfg)

	alice, err := dialTestClient(t, addr, aPriv, srv.PublicKey())
	if err != nil {
		t.Fatalf("подключение A: %v", err)
	}
	bob, err := dialTestClient(t, addr, bPriv, srv.PublicKey())
	if err != nil {
		t.Fatalf("подключение B: %v", err)
	}

	waitForPeers(t, srv, 2)

	// Ротацию делает только B. Сервер обязан переключить на новое поколение
	// именно тот канал, что ведёт к B, не тронув канал к A.
	if err := bob.rekey(); err != nil {
		t.Fatalf("ротация B: %v", err)
	}

	packet := ipv4Packet(alice.config.Address.Addr(), bob.config.Address.Addr(), "A пишет B")
	if err := alice.send(noise.FrameData, packet); err != nil {
		t.Fatalf("отправка: %v", err)
	}

	_, got, err := bob.receive(3 * time.Second)
	if err != nil {
		t.Fatalf("B не получил пакет после своей ротации: %v", err)
	}
	if string(got[20:]) != "A пишет B" {
		t.Fatalf("получено %q", got[20:])
	}
}

func TestFramesFromPreviousEpochStillAccepted(t *testing.T) {
	cfg, aPriv, bPriv := twoPeerConfig(t)
	srv, addr := startTestServer(t, cfg)

	alice, err := dialTestClient(t, addr, aPriv, srv.PublicKey())
	if err != nil {
		t.Fatalf("подключение A: %v", err)
	}
	bob, err := dialTestClient(t, addr, bPriv, srv.PublicKey())
	if err != nil {
		t.Fatalf("подключение B: %v", err)
	}

	waitForPeers(t, srv, 2)

	// Кадр зашифрован старым поколением, а отправлен после ротации -
	// ровно то, что происходит с датаграммой, задержавшейся в пути.
	packet := ipv4Packet(alice.config.Address.Addr(), bob.config.Address.Addr(), "запоздавший")
	stale, err := alice.keys.Seal(nil, noise.FrameData, packet)
	if err != nil {
		t.Fatalf("шифрование старым поколением: %v", err)
	}

	if err := alice.rekey(); err != nil {
		t.Fatalf("ротация: %v", err)
	}
	if err := alice.conn.SendDatagram(stale); err != nil {
		t.Fatalf("отправка запоздавшего кадра: %v", err)
	}

	_, got, err := bob.receive(3 * time.Second)
	if err != nil {
		t.Fatalf("кадр прошлого поколения отброшен: %v", err)
	}
	if string(got[20:]) != "запоздавший" {
		t.Fatalf("получено %q", got[20:])
	}
}

// waitForPeers ждёт, пока сервер зарегистрирует ожидаемое число пиров:
// регистрация происходит в отдельной горутине, сразу после ответа клиенту.
func waitForPeers(t *testing.T, srv *Server, want int) {
	t.Helper()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		srv.mu.RLock()
		got := len(srv.byKey)
		srv.mu.RUnlock()

		if got == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("сервер так и не зарегистрировал %d пиров", want)
}
