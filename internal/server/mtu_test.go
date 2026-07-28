package server

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/statamirov/lvpn/noise"
)

// datagramLimit узнаёт фактический предел датаграммы у живого соединения.
// Заведомо огромный запрос не проходит проверку размера, поэтому предел
// возвращается ошибкой и в сеть ничего не уходит.
func datagramLimit(t *testing.T, conn *quic.Conn) int {
	t.Helper()

	err := conn.SendDatagram(make([]byte, 64<<10))
	if err == nil {
		t.Fatal("датаграмма в 64 КБ прошла - так быть не может")
	}

	var tooLarge *quic.DatagramTooLargeError
	if !asDatagramTooLarge(err, &tooLarge) {
		t.Fatalf("неожиданная ошибка вместо предела: %v", err)
	}
	return int(tooLarge.MaxDatagramPayloadSize)
}

func asDatagramTooLarge(err error, target **quic.DatagramTooLargeError) bool {
	e, ok := err.(*quic.DatagramTooLargeError)
	if ok {
		*target = e
	}
	return ok
}

// Регрессия: MTU по умолчанию обязан пролезать с первого пакета.
//
// До определения MTU пути quic-go шлёт пакеты по 1280 байт, и внутренний
// пакет крупнее ~1227 не помещается, даже если путь держит 1500. Значение
// 1400 однажды сюда не влезло: мелкий трафик ходил, крупный молча пропадал,
// и снаружи это выглядело как «интернет не работает».
func TestDefaultMTUFitsFromFirstPacket(t *testing.T) {
	cfg, aPriv, _ := adminConfig(t)
	srv, addr := startTestServer(t, cfg)

	client, err := dialTestClient(t, addr, aPriv, srv.PublicKey())
	if err != nil {
		t.Fatalf("подключение: %v", err)
	}

	limit := datagramLimit(t, client.conn)
	needed := DefaultMTU + noise.Overhead

	t.Logf("предел датаграммы %d байт, кадр при MTU %d занимает %d",
		limit, DefaultMTU, needed)

	if needed > limit {
		t.Fatalf("MTU по умолчанию %d не помещается: нужно %d байт, доступно %d - "+
			"крупные пакеты будут теряться", DefaultMTU, needed, limit)
	}
}

// Кадр полного размера должен доезжать до другого пира целиком.
func TestFullSizePacketReachesPeer(t *testing.T) {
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

	// Пакет ровно в MTU: именно такие теряются, когда MTU завышен.
	body := make([]byte, DefaultMTU-20)
	for i := range body {
		body[i] = byte('a' + i%26)
	}
	packet := ipv4Packet(alice.config.Address.Addr(), bob.config.Address.Addr(), string(body))
	if len(packet) != DefaultMTU {
		t.Fatalf("пакет длиной %d, ожидался ровно %d", len(packet), DefaultMTU)
	}

	if err := alice.send(noise.FrameData, packet); err != nil {
		t.Fatalf("отправка пакета в полный MTU: %v", err)
	}

	_, got, err := bob.receive(3 * time.Second)
	if err != nil {
		t.Fatalf("пакет в полный MTU не дошёл: %v", err)
	}
	if len(got) != DefaultMTU {
		t.Fatalf("получено %d байт из %d", len(got), DefaultMTU)
	}
}

// Пакет заметно крупнее MTU обязан быть отвергнут на отправке, а не молча
// потерян где-то в пути: именно эта ошибка сообщает клиенту фактический предел.
func TestOversizedPacketIsRejectedWithLimit(t *testing.T) {
	cfg, aPriv, _ := adminConfig(t)
	srv, addr := startTestServer(t, cfg)

	client, err := dialTestClient(t, addr, aPriv, srv.PublicKey())
	if err != nil {
		t.Fatalf("подключение: %v", err)
	}

	limit := datagramLimit(t, client.conn)
	if limit <= noise.Overhead {
		t.Fatalf("предел датаграммы %d меньше служебных данных", limit)
	}

	oversized := make([]byte, limit+1-noise.Overhead)
	frame, err := client.keys.Seal(nil, noise.FrameData, oversized)
	if err != nil {
		t.Fatalf("шифрование: %v", err)
	}

	err = client.conn.SendDatagram(frame)
	var tooLarge *quic.DatagramTooLargeError
	if !asDatagramTooLarge(err, &tooLarge) {
		t.Fatalf("кадр сверх предела принят, ошибка: %v", err)
	}
	if int(tooLarge.MaxDatagramPayloadSize) != limit {
		t.Fatalf("сообщённый предел %d, ожидался %d", tooLarge.MaxDatagramPayloadSize, limit)
	}
}
