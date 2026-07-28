package server

import (
	"testing"
	"time"

	"github.com/statamirov/lvpn/internal/adminapi"
	"github.com/statamirov/lvpn/noise"
)

// Здесь проверяется сценарий выдачи конфигурации целиком: сводка отдаёт
// всё, что нужно для client.json, ключ генерируется на стороне управления,
// а выписанный пир немедленно подключается. Сборку самого файла делает
// lvpn-ctl, но без этих гарантий от сервера она была бы бессмысленной.

func TestStatusCarriesEverythingClientNeeds(t *testing.T) {
	cfg, _, _ := adminConfig(t)
	cfg.TLSServerName = "vpn.example.com"
	cfg.Listen = ":51820"

	srv, _ := startTestServer(t, cfg)
	socket := startAdminSocket(t, srv)

	resp, err := adminapi.Local(socket, adminapi.Request{Command: adminapi.CmdStatus})
	if err != nil {
		t.Fatalf("сводка: %v", err)
	}
	if !resp.OK || resp.Status == nil {
		t.Fatalf("сервер отказал: %s", resp.Error)
	}

	if resp.Status.PublicKey != srv.PublicKey().String() {
		t.Fatalf("публичный ключ %q не совпал с ключом сервера", resp.Status.PublicKey)
	}
	if resp.Status.Listen != ":51820" {
		t.Fatalf("listen %q, ожидалось :51820", resp.Status.Listen)
	}
	if resp.Status.TLSServerName != "vpn.example.com" {
		t.Fatalf("tls_server_name %q", resp.Status.TLSServerName)
	}
}

func TestProvisionedPeerConnectsImmediately(t *testing.T) {
	cfg, _, _ := adminConfig(t)
	srv, addr := startTestServer(t, cfg)
	socket := startAdminSocket(t, srv)

	// Ключ рождается на стороне управления, на сервер уезжает только
	// публичная часть — ровно то, что делает lvpn-ctl peer new.
	priv, pub, err := noise.GenerateKey()
	if err != nil {
		t.Fatalf("генерация ключей: %v", err)
	}

	until := time.Now().Add(720 * time.Hour).Format(time.RFC3339)
	resp, err := adminapi.Local(socket, adminapi.Request{
		Command: adminapi.CmdPeerAdd,
		Peer: &adminapi.PeerSpec{
			Name:       "phone",
			PublicKey:  pub.String(),
			ExpiresAt:  until,
			QuotaBytes: 100 << 30,
		},
	})
	if err != nil {
		t.Fatalf("добавление: %v", err)
	}
	if !resp.OK {
		t.Fatalf("сервер отказал: %s", resp.Error)
	}

	client, err := dialTestClient(t, addr, priv, srv.PublicKey())
	if err != nil {
		t.Fatalf("выписанный пир не подключился: %v", err)
	}
	if !cfg.Subnet.Contains(client.config.Address.Addr()) {
		t.Fatalf("выдан адрес %s вне подсети", client.config.Address)
	}

	// Лимиты должны быть видны в списке — по ним считают подписку.
	list, err := adminapi.Local(socket, adminapi.Request{Command: adminapi.CmdPeerList})
	if err != nil {
		t.Fatalf("список: %v", err)
	}
	var found *adminapi.PeerView
	for i := range list.Peers {
		if list.Peers[i].Name == "phone" {
			found = &list.Peers[i]
		}
	}
	if found == nil {
		t.Fatal("выписанный пир не попал в список")
	}
	if found.QuotaBytes != 100<<30 || found.ExpiresAt == "" {
		t.Fatalf("лимиты не сохранились: %+v", found)
	}
	if found.Role != string(RoleUser) {
		t.Fatalf("роль %q, ожидалась user", found.Role)
	}
}
