package server

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// deploy.sh выписывает конфигурацию сервера сам и потому дублирует значения,
// которые в коде заданы константами. Однажды они уже разошлись: константа
// стала 1400, скрипт остался с 1200. Тесты ниже держат их в согласии.

func readDeployScript(t *testing.T) string {
	t.Helper()

	path := filepath.Join("..", "..", "deploy.sh")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("скрипт развёртывания недоступен: %v", err)
	}
	return string(data)
}

func TestDeployScriptUsesCurrentDefaultMTU(t *testing.T) {
	script := readDeployScript(t)

	m := regexp.MustCompile(`(?m)^MTU=(\d+)`).FindStringSubmatch(script)
	if m == nil {
		t.Fatal("в deploy.sh не найдено значение MTU")
	}

	got, err := strconv.Atoi(m[1])
	if err != nil {
		t.Fatalf("MTU в скрипте не число: %v", err)
	}
	if got != DefaultMTU {
		t.Fatalf("deploy.sh ставит MTU %d, а DefaultMTU в коде %d - "+
			"значения разошлись", got, DefaultMTU)
	}
}

func TestDeployScriptUsesCurrentDefaultPaths(t *testing.T) {
	script := readDeployScript(t)

	paths := map[string]string{
		"peer_store":   DefaultPeerStore,
		"admin_socket": DefaultAdminSocket,
	}
	for field, want := range paths {
		if !strings.Contains(script, `"`+field+`": "`+want+`"`) {
			t.Errorf("deploy.sh не прописывает %s = %q", field, want)
		}
	}
}

func TestDeployScriptUsesCurrentDefaultPort(t *testing.T) {
	script := readDeployScript(t)

	m := regexp.MustCompile(`(?m)^VPN_PORT=(\d+)`).FindStringSubmatch(script)
	if m == nil {
		t.Fatal("в deploy.sh не найден порт")
	}
	if want := strings.TrimPrefix(DefaultListen, ":"); m[1] != want {
		t.Fatalf("deploy.sh слушает порт %s, а DefaultListen в коде %s", m[1], DefaultListen)
	}
}

// Конфигурация из скрипта должна покрывать все поля, которые понимает сервер.
// Пользователь потом читает и правит этот файл руками, и догадываться,
// что подставится по умолчанию, ему не должно приходиться.
func TestDeployScriptWritesEveryServerField(t *testing.T) {
	script := readDeployScript(t)

	fields := []string{
		"listen", "private_key", "tls_server_name",
		"subnet", "address", "mtu", "tun_name",
		"setup_nat", "egress_interface", "allow_peer_to_peer",
		"dns", "routes",
		"peer_store", "admin_socket",
		"peers",
	}
	for _, field := range fields {
		if !strings.Contains(script, `"`+field+`":`) {
			t.Errorf("deploy.sh не прописывает поле %q в server.json", field)
		}
	}
}

// В примерах и в скрипте не должно быть говорящих имён: SNI уходит
// в ClientHello открытым текстом, и поиск по ключевым словам ловит его
// первым делом. Имя вида vpn.example.com сводит маскировку на нет.
func TestNoRevealingHostnamesInExamples(t *testing.T) {
	files := []string{
		filepath.Join("..", "..", "deploy.sh"),
		filepath.Join("..", "..", "README.md"),
		filepath.Join("..", "..", "DEPLOY.md"),
		filepath.Join("..", "..", "examples", "server.json"),
		filepath.Join("..", "..", "examples", "client.json"),
	}
	revealing := []string{"vpn.example.com", "proxy.example.com", "tunnel.example.com"}

	for _, path := range files {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, name := range revealing {
			if strings.Contains(string(data), name) {
				t.Errorf("%s предлагает имя %q: слово в SNI видно DPI открытым текстом",
					filepath.Base(path), name)
			}
		}
	}
}
