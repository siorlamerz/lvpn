package main

import (
	"strings"
	"testing"
	"time"

	"github.com/siorlamerz/lvpn/internal/adminapi"
)

func TestParseCommand(t *testing.T) {
	const key = "0000000000000000000000000000000000000000000="

	tests := map[string]struct {
		args []string
		want adminapi.Request
	}{
		"список": {
			args: []string{"peer", "list"},
			want: adminapi.Request{Command: adminapi.CmdPeerList},
		},
		"сводка": {
			args: []string{"status"},
			want: adminapi.Request{Command: adminapi.CmdStatus},
		},
		"удаление": {
			args: []string{"peer", "remove", "-key", key},
			want: adminapi.Request{Command: adminapi.CmdPeerRemove, PublicKey: key},
		},
		"добавление": {
			args: []string{"peer", "add", "-name", "phone", "-key", key},
			want: adminapi.Request{
				Command: adminapi.CmdPeerAdd,
				Peer:    &adminapi.PeerSpec{Name: "phone", PublicKey: key},
			},
		},
		"добавление с адресом": {
			args: []string{"peer", "add", "-key", key, "-address", "10.9.0.5"},
			want: adminapi.Request{
				Command: adminapi.CmdPeerAdd,
				Peer:    &adminapi.PeerSpec{PublicKey: key, Address: "10.9.0.5"},
			},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got, err := parseCommand(tc.args)
			if err != nil {
				t.Fatalf("разбор: %v", err)
			}
			if got.Command != tc.want.Command || got.PublicKey != tc.want.PublicKey {
				t.Fatalf("получено %+v, ожидалось %+v", got, tc.want)
			}
			if (got.Peer == nil) != (tc.want.Peer == nil) {
				t.Fatalf("описание пира: получено %+v", got.Peer)
			}
			if got.Peer != nil && *got.Peer != *tc.want.Peer {
				t.Fatalf("пир %+v, ожидался %+v", *got.Peer, *tc.want.Peer)
			}
		})
	}
}

func TestParseCommandConvertsDurationToDeadline(t *testing.T) {
	const key = "0000000000000000000000000000000000000000000="

	req, err := parseCommand([]string{"peer", "add", "-key", key, "-expires", "720h"})
	if err != nil {
		t.Fatalf("разбор: %v", err)
	}

	// Срок уезжает на сервер абсолютным моментом: часы сторон могут
	// разойтись, а относительная длительность превратилась бы в разный
	// момент окончания у клиента и у сервера.
	deadline, err := time.Parse(time.RFC3339, req.Peer.ExpiresAt)
	if err != nil {
		t.Fatalf("срок %q не разобрался: %v", req.Peer.ExpiresAt, err)
	}

	expected := time.Now().Add(720 * time.Hour)
	if diff := deadline.Sub(expected); diff > time.Minute || diff < -time.Minute {
		t.Fatalf("срок %s разошёлся с ожидаемым %s", deadline, expected)
	}
}

func TestParseCommandRejectsBadInput(t *testing.T) {
	const key = "0000000000000000000000000000000000000000000="

	tests := map[string]struct {
		args []string
		want string
	}{
		"без команды":             {[]string{}, "не указана команда"},
		"неизвестная команда":     {[]string{"peer.destroy"}, "неизвестная команда"},
		"peer без действия":       {[]string{"peer"}, "не указано действие"},
		"неизвестное действие":    {[]string{"peer", "upgrade"}, "неизвестное действие"},
		"добавление без ключа":    {[]string{"peer", "add", "-name", "phone"}, "не указан -key"},
		"удаление без ключа":      {[]string{"peer", "remove"}, "не указан -key"},
		"два способа задать срок": {[]string{"peer", "add", "-key", key, "-expires", "1h", "-expires-at", "2026-01-01T00:00:00Z"}, "либо"},
		"кривой формат срока":     {[]string{"peer", "add", "-key", key, "-expires-at", "завтра"}, "RFC 3339"},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := parseCommand(tc.args)
			if err == nil {
				t.Fatal("некорректный ввод принят")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ошибка %q не упоминает %q", err, tc.want)
			}
		})
	}
}
