package server

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/siorlamerz/lvpn/noise"
)

func testKey(t *testing.T) (noise.PrivateKey, noise.PublicKey) {
	t.Helper()

	priv, pub, err := noise.GenerateKey()
	if err != nil {
		t.Fatalf("генерация ключа: %v", err)
	}
	return priv, pub
}

// newTestRegistry собирает реестр с хранилищем во временном каталоге.
func newTestRegistry(t *testing.T, staticPeers ...PeerConfig) (*registry, string) {
	t.Helper()

	path := filepath.Join(t.TempDir(), "peers.json")
	cfg := Config{
		Subnet:  netip.MustParsePrefix("10.9.0.0/24"),
		Address: netip.MustParseAddr("10.9.0.1"),
		Peers:   staticPeers,
	}

	alloc, err := newAllocator(cfg.Subnet, nil)
	if err != nil {
		t.Fatalf("создание пула: %v", err)
	}
	reg, err := newRegistry(cfg, alloc, newPeerStore(path))
	if err != nil {
		t.Fatalf("создание реестра: %v", err)
	}
	return reg, path
}

// reloadRegistry поднимает реестр заново поверх того же хранилища -
// так выглядит перезапуск демона.
func reloadRegistry(t *testing.T, path string) *registry {
	t.Helper()

	cfg := Config{
		Subnet:  netip.MustParsePrefix("10.9.0.0/24"),
		Address: netip.MustParseAddr("10.9.0.1"),
	}
	alloc, err := newAllocator(cfg.Subnet, nil)
	if err != nil {
		t.Fatalf("создание пула: %v", err)
	}
	reg, err := newRegistry(cfg, alloc, newPeerStore(path))
	if err != nil {
		t.Fatalf("восстановление реестра: %v", err)
	}
	return reg
}

func TestConfigPeersAreAdmins(t *testing.T) {
	_, adminPub := testKey(t)
	reg, _ := newTestRegistry(t, PeerConfig{Name: "admin", PublicKey: adminPub})

	got, ok := reg.lookup(adminPub)
	if !ok {
		t.Fatal("пир из конфигурации не найден")
	}
	if got.Role != RoleAdmin {
		t.Fatalf("роль %q, ожидалась admin", got.Role)
	}
}

func TestConfigPeerCanBeDowngraded(t *testing.T) {
	_, pub := testKey(t)
	reg, _ := newTestRegistry(t, PeerConfig{Name: "obychniy", PublicKey: pub, Role: RoleUser})

	got, _ := reg.lookup(pub)
	if got.Role != RoleUser {
		t.Fatalf("роль %q, ожидалась user - явное указание должно побеждать", got.Role)
	}
}

func TestAddedPeersAreAlwaysUsers(t *testing.T) {
	reg, _ := newTestRegistry(t)
	_, pub := testKey(t)

	// Попытка выписать себе администратора через команду добавления
	// не должна проходить: повышать роль можно только через конфигурацию.
	added, err := reg.add(PeerConfig{Name: "hacker", PublicKey: pub, Role: RoleAdmin})
	if err != nil {
		t.Fatalf("добавление: %v", err)
	}
	if added.Role != RoleUser {
		t.Fatalf("роль %q, ожидалась user", added.Role)
	}

	got, _ := reg.lookup(pub)
	if got.Role != RoleUser {
		t.Fatalf("в реестре роль %q", got.Role)
	}
}

func TestAddedPeerSurvivesRestart(t *testing.T) {
	reg, path := newTestRegistry(t)
	_, pub := testKey(t)

	if _, err := reg.add(PeerConfig{Name: "phone", PublicKey: pub}); err != nil {
		t.Fatalf("добавление: %v", err)
	}

	// Поднимаем реестр заново поверх того же файла - как после перезапуска.
	alloc, err := newAllocator(netip.MustParsePrefix("10.9.0.0/24"), nil)
	if err != nil {
		t.Fatalf("создание пула: %v", err)
	}
	restored, err := newRegistry(Config{
		Subnet:  netip.MustParsePrefix("10.9.0.0/24"),
		Address: netip.MustParseAddr("10.9.0.1"),
	}, alloc, newPeerStore(path))
	if err != nil {
		t.Fatalf("восстановление реестра: %v", err)
	}

	got, ok := restored.lookup(pub)
	if !ok {
		t.Fatal("добавленный пир не пережил перезапуск")
	}
	if got.Name != "phone" {
		t.Fatalf("имя пира %q", got.Name)
	}
}

func TestRemoveRejectsConfigPeer(t *testing.T) {
	_, pub := testKey(t)
	reg, _ := newTestRegistry(t, PeerConfig{Name: "admin", PublicKey: pub})

	_, err := reg.remove(pub)
	if err == nil {
		t.Fatal("пир из конфигурации удалён командой")
	}
	if !strings.Contains(err.Error(), "конфигурации") {
		t.Fatalf("ошибка %q не объясняет причину", err)
	}
}

func TestRemoveDeletesFromStore(t *testing.T) {
	reg, path := newTestRegistry(t)
	_, pub := testKey(t)

	if _, err := reg.add(PeerConfig{Name: "phone", PublicKey: pub}); err != nil {
		t.Fatalf("добавление: %v", err)
	}
	if _, err := reg.remove(pub); err != nil {
		t.Fatalf("удаление: %v", err)
	}
	if _, ok := reg.lookup(pub); ok {
		t.Fatal("удалённый пир остался в реестре")
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("чтение хранилища: %v", err)
	}
	if strings.Contains(string(data), pub.String()) {
		t.Fatal("удалённый пир остался в файле")
	}
}

func TestAddRejectsDuplicatesAndBadAddresses(t *testing.T) {
	_, adminPub := testKey(t)
	reg, _ := newTestRegistry(t, PeerConfig{Name: "admin", PublicKey: adminPub})

	_, pub := testKey(t)
	if _, err := reg.add(PeerConfig{Name: "first", PublicKey: pub, Address: netip.MustParseAddr("10.9.0.50")}); err != nil {
		t.Fatalf("добавление: %v", err)
	}

	_, otherPub := testKey(t)
	tests := map[string]struct {
		peer PeerConfig
		want string
	}{
		"дубль ключа": {
			PeerConfig{PublicKey: pub}, "уже добавлен",
		},
		"ключ из конфигурации": {
			PeerConfig{PublicKey: adminPub}, "конфигурации",
		},
		"занятый адрес": {
			PeerConfig{PublicKey: otherPub, Address: netip.MustParseAddr("10.9.0.50")}, "закреплён",
		},
		"адрес сервера": {
			PeerConfig{PublicKey: otherPub, Address: netip.MustParseAddr("10.9.0.1")}, "серверу",
		},
		"адрес вне подсети": {
			PeerConfig{PublicKey: otherPub, Address: netip.MustParseAddr("192.168.1.5")}, "вне подсети",
		},
		"без ключа": {
			PeerConfig{Name: "безымянный"}, "публичный ключ",
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := reg.add(tc.peer); err == nil {
				t.Fatal("некорректный пир принят")
			} else if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ошибка %q не упоминает %q", err, tc.want)
			}
		})
	}
}

func TestPinnedAddressStaysOutOfPool(t *testing.T) {
	reg, _ := newTestRegistry(t)
	_, pub := testKey(t)

	pinned := netip.MustParseAddr("10.9.0.50")
	if _, err := reg.add(PeerConfig{Name: "pinned", PublicKey: pub, Address: pinned}); err != nil {
		t.Fatalf("добавление: %v", err)
	}

	// Закреплённый адрес обязан выпасть из динамической выдачи сразу,
	// не дожидаясь перезапуска.
	for {
		addr, ok := reg.alloc.alloc()
		if !ok {
			break
		}
		if addr == pinned {
			t.Fatalf("закреплённый адрес %s выдан из пула", pinned)
		}
	}
}

func TestReplaceStaticReportsStalePeers(t *testing.T) {
	_, keptPub := testKey(t)
	_, droppedPub := testKey(t)

	reg, _ := newTestRegistry(t,
		PeerConfig{Name: "kept", PublicKey: keptPub},
		PeerConfig{Name: "dropped", PublicKey: droppedPub},
	)

	stale := reg.replaceStatic([]PeerConfig{{Name: "kept", PublicKey: keptPub}})

	if len(stale) != 1 || stale[0] != droppedPub {
		t.Fatalf("устаревшими признаны %v, ожидался только удалённый пир", stale)
	}
	if _, ok := reg.lookup(droppedPub); ok {
		t.Fatal("удалённый из конфигурации пир остался в реестре")
	}
	if _, ok := reg.lookup(keptPub); !ok {
		t.Fatal("оставшийся пир пропал из реестра")
	}
}

func TestReplaceStaticDetectsRoleChange(t *testing.T) {
	_, pub := testKey(t)
	reg, _ := newTestRegistry(t, PeerConfig{Name: "peer", PublicKey: pub})

	// Понижение до пользователя обязано разорвать текущее подключение:
	// оно живёт по прежним, более широким правилам.
	stale := reg.replaceStatic([]PeerConfig{{Name: "peer", PublicKey: pub, Role: RoleUser}})

	if len(stale) != 1 || stale[0] != pub {
		t.Fatalf("смена роли не отмечена как устаревание: %v", stale)
	}
	got, _ := reg.lookup(pub)
	if got.Role != RoleUser {
		t.Fatalf("роль после перезагрузки %q", got.Role)
	}
}

func TestConfigPeerOverridesStoreEntry(t *testing.T) {
	reg, path := newTestRegistry(t)
	_, pub := testKey(t)

	if _, err := reg.add(PeerConfig{Name: "byl-polzovatelem", PublicKey: pub}); err != nil {
		t.Fatalf("добавление: %v", err)
	}

	// Тот же ключ появился в конфигурации - пир должен стать администратором,
	// а запись из хранилища больше не должна его маскировать.
	reg.replaceStatic([]PeerConfig{{Name: "teper-admin", PublicKey: pub}})

	got, ok := reg.lookup(pub)
	if !ok {
		t.Fatal("пир пропал из реестра")
	}
	if got.Role != RoleAdmin {
		t.Fatalf("роль %q, ожидалась admin", got.Role)
	}
	_ = path
}

func TestExpiredPeersReported(t *testing.T) {
	past := time.Now().Add(-time.Hour)
	future := time.Now().Add(time.Hour)

	_, expiredPub := testKey(t)
	_, activePub := testKey(t)
	_, foreverPub := testKey(t)

	reg, _ := newTestRegistry(t,
		PeerConfig{Name: "istyok", PublicKey: expiredPub, ExpiresAt: &past},
		PeerConfig{Name: "aktiven", PublicKey: activePub, ExpiresAt: &future},
		PeerConfig{Name: "bessrochno", PublicKey: foreverPub},
	)

	denied := reg.denied(time.Now())
	if len(denied) != 1 || denied[0].key != expiredPub {
		t.Fatalf("отказ получили %v, ожидался один пир", denied)
	}
	if !strings.Contains(denied[0].reason, "срок") {
		t.Fatalf("причина %q не про срок", denied[0].reason)
	}
}

func TestPeerExpiry(t *testing.T) {
	now := time.Now()
	past := now.Add(-time.Minute)
	future := now.Add(time.Minute)

	tests := map[string]struct {
		peer PeerConfig
		want bool
	}{
		"без срока":      {PeerConfig{}, false},
		"срок впереди":   {PeerConfig{ExpiresAt: &future}, false},
		"срок в прошлом": {PeerConfig{ExpiresAt: &past}, true},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			if got := tc.peer.Expired(now); got != tc.want {
				t.Fatalf("Expired() = %v, ожидалось %v", got, tc.want)
			}
		})
	}
}
