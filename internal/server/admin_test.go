package server

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/statamirov/lvpn/internal/adminapi"
	"github.com/statamirov/lvpn/noise"
)

// admin отправляет команду управления по туннелю и ждёт ответ.
func (c *testClient) admin(req adminapi.Request) (adminapi.Response, error) {
	payload, err := adminapi.Encode(req)
	if err != nil {
		return adminapi.Response{}, err
	}
	if err := c.control.Send(noise.FrameAdminRequest, payload); err != nil {
		return adminapi.Response{}, err
	}

	kind, data, err := c.control.Receive()
	if err != nil {
		return adminapi.Response{}, err
	}
	if kind != noise.FrameAdminResponse {
		return adminapi.Response{}, fmt.Errorf("вместо ответа управления пришёл кадр %d", kind)
	}

	var resp adminapi.Response
	if err := adminapi.Decode(data, &resp); err != nil {
		return adminapi.Response{}, err
	}
	return resp, nil
}

// adminConfig готовит сервер с одним администратором и одним обычным пиром.
func adminConfig(t *testing.T) (cfg Config, adminPriv, userPriv noise.PrivateKey) {
	t.Helper()

	serverPriv, _, err := noise.GenerateKey()
	if err != nil {
		t.Fatalf("ключ сервера: %v", err)
	}
	adminPriv, adminPub := testKey(t)
	userPriv, userPub := testKey(t)

	cfg = Config{
		PrivateKey: serverPriv,
		Subnet:     netip.MustParsePrefix("10.9.0.0/24"),
		Peers: []PeerConfig{
			{Name: "admin", PublicKey: adminPub},
			{Name: "user", PublicKey: userPub, Role: RoleUser},
		},
	}
	return cfg, adminPriv, userPriv
}

func TestAdminAddsPeerOverTunnel(t *testing.T) {
	cfg, adminPriv, _ := adminConfig(t)
	srv, addr := startTestServer(t, cfg)

	admin, err := dialTestClient(t, addr, adminPriv, srv.PublicKey())
	if err != nil {
		t.Fatalf("подключение администратора: %v", err)
	}

	newPriv, newPub := testKey(t)
	resp, err := admin.admin(adminapi.Request{
		Command: adminapi.CmdPeerAdd,
		Peer:    &adminapi.PeerSpec{Name: "novyi", PublicKey: newPub.String()},
	})
	if err != nil {
		t.Fatalf("команда добавления: %v", err)
	}
	if !resp.OK {
		t.Fatalf("сервер отказал: %s", resp.Error)
	}

	// Главное свойство: добавленный пир подключается сразу, без перезапуска.
	added, err := dialTestClient(t, addr, newPriv, srv.PublicKey())
	if err != nil {
		t.Fatalf("добавленный пир не подключился: %v", err)
	}
	if !cfg.Subnet.Contains(added.config.Address.Addr()) {
		t.Fatalf("выдан адрес %s вне подсети", added.config.Address)
	}
}

func TestRegularPeerCannotManageAccess(t *testing.T) {
	cfg, _, userPriv := adminConfig(t)
	srv, addr := startTestServer(t, cfg)

	user, err := dialTestClient(t, addr, userPriv, srv.PublicKey())
	if err != nil {
		t.Fatalf("подключение пользователя: %v", err)
	}

	_, strangerPub := testKey(t)
	resp, err := user.admin(adminapi.Request{
		Command: adminapi.CmdPeerAdd,
		Peer:    &adminapi.PeerSpec{Name: "levyi", PublicKey: strangerPub.String()},
	})
	if err != nil {
		t.Fatalf("обмен с сервером: %v", err)
	}
	if resp.OK {
		t.Fatal("обычный пир добавил пира в список доступа")
	}
	if _, ok := srv.peers.lookup(strangerPub); ok {
		t.Fatal("пир всё же попал в реестр")
	}
}

func TestAdminRemovesPeerAndKicksIt(t *testing.T) {
	cfg, adminPriv, _ := adminConfig(t)
	srv, addr := startTestServer(t, cfg)

	admin, err := dialTestClient(t, addr, adminPriv, srv.PublicKey())
	if err != nil {
		t.Fatalf("подключение администратора: %v", err)
	}

	victimPriv, victimPub := testKey(t)
	if _, err := srv.peers.add(PeerConfig{Name: "zhertva", PublicKey: victimPub}); err != nil {
		t.Fatalf("добавление: %v", err)
	}
	victim, err := dialTestClient(t, addr, victimPriv, srv.PublicKey())
	if err != nil {
		t.Fatalf("подключение жертвы: %v", err)
	}
	waitForPeers(t, srv, 2)

	resp, err := admin.admin(adminapi.Request{
		Command:   adminapi.CmdPeerRemove,
		PublicKey: victimPub.String(),
	})
	if err != nil {
		t.Fatalf("команда удаления: %v", err)
	}
	if !resp.OK {
		t.Fatalf("сервер отказал: %s", resp.Error)
	}

	// Отзыв доступа обязан рвать текущее подключение, а не ждать разрыва.
	if _, _, err := victim.receive(3 * time.Second); err == nil {
		t.Fatal("удалённый пир остался подключённым")
	}
	if _, err := dialTestClient(t, addr, victimPriv, srv.PublicKey()); err == nil {
		t.Fatal("удалённый пир смог подключиться заново")
	}
}

func TestAdminCannotRemoveConfigPeer(t *testing.T) {
	cfg, adminPriv, userPriv := adminConfig(t)
	srv, addr := startTestServer(t, cfg)

	admin, err := dialTestClient(t, addr, adminPriv, srv.PublicKey())
	if err != nil {
		t.Fatalf("подключение администратора: %v", err)
	}

	userPub, err := userPriv.Public()
	if err != nil {
		t.Fatalf("вывод ключа: %v", err)
	}

	resp, err := admin.admin(adminapi.Request{
		Command:   adminapi.CmdPeerRemove,
		PublicKey: userPub.String(),
	})
	if err != nil {
		t.Fatalf("команда удаления: %v", err)
	}
	if resp.OK {
		t.Fatal("пир из конфигурации удалён по туннелю")
	}
	if _, ok := srv.peers.lookup(userPub); !ok {
		t.Fatal("пир из конфигурации исчез из реестра")
	}
}

func TestExpiredPeerCannotConnect(t *testing.T) {
	cfg, adminPriv, _ := adminConfig(t)
	srv, addr := startTestServer(t, cfg)

	expiredPriv, expiredPub := testKey(t)
	past := time.Now().Add(-time.Hour)
	if _, err := srv.peers.add(PeerConfig{
		Name: "prosrochen", PublicKey: expiredPub, ExpiresAt: &past,
	}); err != nil {
		t.Fatalf("добавление: %v", err)
	}

	if _, err := dialTestClient(t, addr, expiredPriv, srv.PublicKey()); err == nil {
		t.Fatal("пир с истёкшим сроком подключился")
	}

	// Администратор при этом продолжает работать.
	if _, err := dialTestClient(t, addr, adminPriv, srv.PublicKey()); err != nil {
		t.Fatalf("администратор не подключился: %v", err)
	}
}

func TestSubscriptionWithFutureExpiryWorks(t *testing.T) {
	cfg, adminPriv, _ := adminConfig(t)
	srv, addr := startTestServer(t, cfg)

	admin, err := dialTestClient(t, addr, adminPriv, srv.PublicKey())
	if err != nil {
		t.Fatalf("подключение администратора: %v", err)
	}

	subPriv, subPub := testKey(t)
	until := time.Now().Add(30 * 24 * time.Hour).Format(time.RFC3339)

	resp, err := admin.admin(adminapi.Request{
		Command: adminapi.CmdPeerAdd,
		Peer: &adminapi.PeerSpec{
			Name: "podpiska", PublicKey: subPub.String(), ExpiresAt: until,
		},
	})
	if err != nil {
		t.Fatalf("команда добавления: %v", err)
	}
	if !resp.OK {
		t.Fatalf("сервер отказал: %s", resp.Error)
	}
	if len(resp.Peers) != 1 || resp.Peers[0].ExpiresAt == "" {
		t.Fatalf("сервер не вернул срок подписки: %+v", resp.Peers)
	}

	if _, err := dialTestClient(t, addr, subPriv, srv.PublicKey()); err != nil {
		t.Fatalf("пир с действующей подпиской не подключился: %v", err)
	}
}

// startAdminSocket поднимает локальный сокет управления без сети и TUN.
func startAdminSocket(t *testing.T, srv *Server) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "admin.sock")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() {
		defer close(done)
		_ = srv.serveAdminSocket(ctx, path)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	// Сокет появляется асинхронно, дожидаемся готовности.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return path
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("сокет управления так и не появился")
	return ""
}

func TestAdminSocketManagesPeers(t *testing.T) {
	cfg, _, _ := adminConfig(t)
	srv, _ := startTestServer(t, cfg)
	socket := startAdminSocket(t, srv)

	_, pub := testKey(t)
	added, err := adminapi.Local(socket, adminapi.Request{
		Command: adminapi.CmdPeerAdd,
		Peer:    &adminapi.PeerSpec{Name: "cherez-socket", PublicKey: pub.String()},
	})
	if err != nil {
		t.Fatalf("добавление через сокет: %v", err)
	}
	if !added.OK {
		t.Fatalf("сервер отказал: %s", added.Error)
	}
	if _, ok := srv.peers.lookup(pub); !ok {
		t.Fatal("пир не попал в реестр")
	}

	list, err := adminapi.Local(socket, adminapi.Request{Command: adminapi.CmdPeerList})
	if err != nil {
		t.Fatalf("список через сокет: %v", err)
	}
	if len(list.Peers) != 3 {
		t.Fatalf("в списке %d пиров, ожидалось 3", len(list.Peers))
	}

	removed, err := adminapi.Local(socket, adminapi.Request{
		Command:   adminapi.CmdPeerRemove,
		PublicKey: pub.String(),
	})
	if err != nil {
		t.Fatalf("удаление через сокет: %v", err)
	}
	if !removed.OK {
		t.Fatalf("сервер отказал: %s", removed.Error)
	}
	if _, ok := srv.peers.lookup(pub); ok {
		t.Fatal("пир остался в реестре после удаления")
	}
}

func TestAdminSocketReportsStatusAndErrors(t *testing.T) {
	cfg, _, _ := adminConfig(t)
	srv, _ := startTestServer(t, cfg)
	socket := startAdminSocket(t, srv)

	status, err := adminapi.Local(socket, adminapi.Request{Command: adminapi.CmdStatus})
	if err != nil {
		t.Fatalf("сводка: %v", err)
	}
	if status.Status == nil || status.Status.PublicKey != srv.PublicKey().String() {
		t.Fatalf("сводка не сошлась: %+v", status.Status)
	}
	if status.Status.Peers != 2 {
		t.Fatalf("в сводке %d пиров, ожидалось 2", status.Status.Peers)
	}

	// Ошибка должна возвращаться ответом, а не рвать соединение.
	bad, err := adminapi.Local(socket, adminapi.Request{Command: "peer.destroy"})
	if err != nil {
		t.Fatalf("неизвестная команда оборвала обмен: %v", err)
	}
	if bad.OK || !strings.Contains(bad.Error, "неизвестная команда") {
		t.Fatalf("неожиданный ответ: %+v", bad)
	}
}

func TestSocketPermissionsAreRestrictive(t *testing.T) {
	cfg, _, _ := adminConfig(t)
	srv, _ := startTestServer(t, cfg)
	socket := startAdminSocket(t, srv)

	info, err := os.Stat(socket)
	if err != nil {
		t.Fatalf("состояние сокета: %v", err)
	}
	// Права на файл и есть модель доступа: чужие не должны сюда дотянуться.
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("права на сокет %o, ожидались 600", perm)
	}
}

func TestPeerListShowsRolesAndSources(t *testing.T) {
	cfg, adminPriv, _ := adminConfig(t)
	srv, addr := startTestServer(t, cfg)

	admin, err := dialTestClient(t, addr, adminPriv, srv.PublicKey())
	if err != nil {
		t.Fatalf("подключение администратора: %v", err)
	}

	_, addedPub := testKey(t)
	if _, err := srv.peers.add(PeerConfig{Name: "dobavlennyi", PublicKey: addedPub}); err != nil {
		t.Fatalf("добавление: %v", err)
	}

	resp, err := admin.admin(adminapi.Request{Command: adminapi.CmdPeerList})
	if err != nil {
		t.Fatalf("команда списка: %v", err)
	}
	if !resp.OK {
		t.Fatalf("сервер отказал: %s", resp.Error)
	}
	if len(resp.Peers) != 3 {
		t.Fatalf("в списке %d пиров, ожидалось 3", len(resp.Peers))
	}

	// Администраторы идут первыми — так список читается без сортировки глазами.
	if resp.Peers[0].Role != string(RoleAdmin) {
		t.Fatalf("первым идёт %q с ролью %q", resp.Peers[0].Name, resp.Peers[0].Role)
	}

	byName := make(map[string]adminapi.PeerView, len(resp.Peers))
	for _, p := range resp.Peers {
		byName[p.Name] = p
	}
	if got := byName["admin"]; got.Source != adminapi.SourceConfig {
		t.Fatalf("администратор помечен источником %q", got.Source)
	}
	if got := byName["dobavlennyi"]; got.Source != adminapi.SourceStore {
		t.Fatalf("добавленный пир помечен источником %q", got.Source)
	}
	if got := byName["admin"]; !got.Connected {
		t.Fatal("подключённый администратор помечен как офлайн")
	}
}
