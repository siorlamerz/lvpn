package server

import (
	"strings"
	"testing"
	"time"

	"github.com/siorlamerz/lvpn/internal/adminapi"
	"github.com/siorlamerz/lvpn/noise"
)

func TestQuotaExceeded(t *testing.T) {
	tests := map[string]struct {
		peer PeerConfig
		want bool
	}{
		"без лимита":        {PeerConfig{UsedBytes: 1 << 40}, false},
		"расход в пределах": {PeerConfig{QuotaBytes: 100, UsedBytes: 99}, false},
		"расход равен":      {PeerConfig{QuotaBytes: 100, UsedBytes: 100}, true},
		"расход выше":       {PeerConfig{QuotaBytes: 100, UsedBytes: 101}, true},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			if got := tc.peer.QuotaExceeded(); got != tc.want {
				t.Fatalf("QuotaExceeded() = %v, ожидалось %v", got, tc.want)
			}
		})
	}
}

func TestAccessDeniedReportsReason(t *testing.T) {
	past := time.Now().Add(-time.Hour)
	now := time.Now()

	tests := map[string]struct {
		peer PeerConfig
		want string
	}{
		"всё в порядке": {PeerConfig{}, ""},
		"истёк срок":    {PeerConfig{ExpiresAt: &past}, "срок"},
		"кончился трафик": {
			PeerConfig{QuotaBytes: 10, UsedBytes: 10}, "лимит трафика",
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got := tc.peer.AccessDenied(now)
			if tc.want == "" {
				if got != "" {
					t.Fatalf("отказ без причины: %q", got)
				}
				return
			}
			if !strings.Contains(got, tc.want) {
				t.Fatalf("причина %q не упоминает %q", got, tc.want)
			}
		})
	}
}

func TestUsageAccumulatesAndPersists(t *testing.T) {
	reg, path := newTestRegistry(t)
	_, pub := testKey(t)

	if _, err := reg.add(PeerConfig{Name: "gost", PublicKey: pub, QuotaBytes: 1000}); err != nil {
		t.Fatalf("добавление: %v", err)
	}

	if exceeded := reg.addUsage(pub, 400); exceeded {
		t.Fatal("квота признана исчерпанной раньше времени")
	}
	if exceeded := reg.addUsage(pub, 400); exceeded {
		t.Fatal("квота признана исчерпанной раньше времени")
	}
	if exceeded := reg.addUsage(pub, 400); !exceeded {
		t.Fatal("превышение квоты не замечено")
	}

	if err := reg.flushUsage(); err != nil {
		t.Fatalf("сохранение расхода: %v", err)
	}

	// Расход обязан пережить перезапуск, иначе лимит ничего не значит.
	restored := reloadRegistry(t, path)
	got, ok := restored.lookup(pub)
	if !ok {
		t.Fatal("пир пропал после перезапуска")
	}
	if got.UsedBytes != 1200 {
		t.Fatalf("расход после перезапуска %d, ожидалось 1200", got.UsedBytes)
	}
	if !got.QuotaExceeded() {
		t.Fatal("после перезапуска квота снова считается свободной")
	}
}

func TestFlushUsageSkipsUnchanged(t *testing.T) {
	reg, _ := newTestRegistry(t)

	// Ничего не менялось - записи файла быть не должно, иначе таймер
	// молотил бы диск на простаивающем сервере.
	if err := reg.flushUsage(); err != nil {
		t.Fatalf("сохранение: %v", err)
	}
	if reg.usageDirty {
		t.Fatal("пустое сохранение оставило пометку об изменениях")
	}
}

func TestRenewExtendsSubscription(t *testing.T) {
	reg, _ := newTestRegistry(t)
	_, pub := testKey(t)

	past := time.Now().Add(-time.Hour)
	if _, err := reg.add(PeerConfig{
		Name: "gost", PublicKey: pub, ExpiresAt: &past, QuotaBytes: 1000, UsedBytes: 1000,
	}); err != nil {
		t.Fatalf("добавление: %v", err)
	}

	before, _ := reg.lookup(pub)
	if before.AccessDenied(time.Now()) == "" {
		t.Fatal("просроченный пир считается действующим")
	}

	future := time.Now().Add(30 * 24 * time.Hour)
	newQuota := uint64(200 << 30)
	updated, err := reg.update(pub, PeerUpdate{
		ExpiresAt:  &future,
		QuotaBytes: &newQuota,
		ResetUsage: true,
	})
	if err != nil {
		t.Fatalf("продление: %v", err)
	}

	if updated.UsedBytes != 0 {
		t.Fatalf("расход после продления %d, ожидался ноль", updated.UsedBytes)
	}
	if updated.QuotaBytes != newQuota {
		t.Fatalf("квота %d, ожидалась %d", updated.QuotaBytes, newQuota)
	}
	if reason := updated.AccessDenied(time.Now()); reason != "" {
		t.Fatalf("после продления доступ всё ещё закрыт: %s", reason)
	}
}

func TestRenewCanClearLimits(t *testing.T) {
	reg, _ := newTestRegistry(t)
	_, pub := testKey(t)

	soon := time.Now().Add(time.Hour)
	if _, err := reg.add(PeerConfig{
		Name: "gost", PublicKey: pub, ExpiresAt: &soon, QuotaBytes: 100,
	}); err != nil {
		t.Fatalf("добавление: %v", err)
	}

	var unlimited uint64
	updated, err := reg.update(pub, PeerUpdate{ClearExpiry: true, QuotaBytes: &unlimited})
	if err != nil {
		t.Fatalf("снятие ограничений: %v", err)
	}
	if updated.ExpiresAt != nil {
		t.Fatalf("срок остался: %s", updated.ExpiresAt)
	}
	if updated.QuotaBytes != 0 {
		t.Fatalf("квота осталась: %d", updated.QuotaBytes)
	}
}

func TestUpdateRejectsBadRequests(t *testing.T) {
	_, staticPub := testKey(t)
	reg, _ := newTestRegistry(t, PeerConfig{Name: "admin", PublicKey: staticPub})

	_, unknownPub := testKey(t)
	future := time.Now().Add(time.Hour)

	tests := map[string]struct {
		key  noise.PublicKey
		upd  PeerUpdate
		want string
	}{
		"пир из конфигурации": {staticPub, PeerUpdate{ExpiresAt: &future}, "конфигурации"},
		"неизвестный пир":     {unknownPub, PeerUpdate{ExpiresAt: &future}, "не найден"},
		"пустое изменение":    {unknownPub, PeerUpdate{}, "ни одно изменение"},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := reg.update(tc.key, tc.upd); err == nil {
				t.Fatal("некорректный запрос принят")
			} else if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ошибка %q не упоминает %q", err, tc.want)
			}
		})
	}
}

func TestPeerOverQuotaCannotConnect(t *testing.T) {
	cfg, adminPriv, _ := adminConfig(t)
	srv, addr := startTestServer(t, cfg)

	spentPriv, spentPub := testKey(t)
	if _, err := srv.peers.add(PeerConfig{
		Name: "istratil", PublicKey: spentPub, QuotaBytes: 1000, UsedBytes: 1000,
	}); err != nil {
		t.Fatalf("добавление: %v", err)
	}

	if _, err := dialTestClient(t, addr, spentPriv, srv.PublicKey()); err == nil {
		t.Fatal("пир с исчерпанной квотой подключился")
	}

	// После продления тот же пир обязан пройти.
	var newQuota uint64 = 10 << 30
	if _, err := srv.peers.update(spentPub, PeerUpdate{QuotaBytes: &newQuota, ResetUsage: true}); err != nil {
		t.Fatalf("продление: %v", err)
	}
	if _, err := dialTestClient(t, addr, spentPriv, srv.PublicKey()); err != nil {
		t.Fatalf("после продления пир не подключился: %v", err)
	}

	if _, err := dialTestClient(t, addr, adminPriv, srv.PublicKey()); err != nil {
		t.Fatalf("администратор не подключился: %v", err)
	}
}

func TestAdminRenewsOverTunnel(t *testing.T) {
	cfg, adminPriv, _ := adminConfig(t)
	srv, addr := startTestServer(t, cfg)

	admin, err := dialTestClient(t, addr, adminPriv, srv.PublicKey())
	if err != nil {
		t.Fatalf("подключение администратора: %v", err)
	}

	_, pub := testKey(t)
	past := time.Now().Add(-time.Hour)
	if _, err := srv.peers.add(PeerConfig{
		Name: "prosrochen", PublicKey: pub, ExpiresAt: &past, QuotaBytes: 100, UsedBytes: 100,
	}); err != nil {
		t.Fatalf("добавление: %v", err)
	}

	until := time.Now().Add(30 * 24 * time.Hour).Format(time.RFC3339)
	quota := uint64(50 << 30)
	resp, err := admin.admin(adminapi.Request{
		Command:   adminapi.CmdPeerUpdate,
		PublicKey: pub.String(),
		Update: &adminapi.UpdateSpec{
			ExpiresAt:  until,
			QuotaBytes: &quota,
			ResetUsage: true,
		},
	})
	if err != nil {
		t.Fatalf("команда продления: %v", err)
	}
	if !resp.OK {
		t.Fatalf("сервер отказал: %s", resp.Error)
	}
	if len(resp.Peers) != 1 {
		t.Fatalf("сервер вернул %d пиров", len(resp.Peers))
	}
	if resp.Peers[0].UsedBytes != 0 || resp.Peers[0].QuotaBytes != quota {
		t.Fatalf("лимиты не применились: %+v", resp.Peers[0])
	}

	got, _ := srv.peers.lookup(pub)
	if reason := got.AccessDenied(time.Now()); reason != "" {
		t.Fatalf("после продления доступ закрыт: %s", reason)
	}
}

func TestAdminCannotRenewConfigPeer(t *testing.T) {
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
		Command:   adminapi.CmdPeerUpdate,
		PublicKey: userPub.String(),
		Update:    &adminapi.UpdateSpec{ClearExpiry: true},
	})
	if err != nil {
		t.Fatalf("команда продления: %v", err)
	}
	if resp.OK {
		t.Fatal("параметры пира из конфигурации изменены по туннелю")
	}
}
