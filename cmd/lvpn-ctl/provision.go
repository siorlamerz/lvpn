package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/statamirov/lvpn/internal/adminapi"
	"github.com/statamirov/lvpn/noise"
)

// provisionRequest - что нужно знать, чтобы выписать готовый конфиг клиента.
type provisionRequest struct {
	name       string
	endpoint   string
	sni        string
	address    string
	expiresAt  string
	quotaBytes uint64
	fullTunnel bool
	output     string
}

// clientConfig - конфигурация клиента в том виде, в каком её читает lvpn-client.
// Своя структура, а не импорт client.Config: у той приватный ключ выводится
// в base64 через MarshalText, и порядок полей менее удобен для чтения глазами.
type clientConfig struct {
	Server     string `json:"server"`
	ServerKey  string `json:"server_key"`
	PrivateKey string `json:"private_key"`

	Name       string `json:"name,omitempty"`
	SNI        string `json:"sni,omitempty"`
	FullTunnel bool   `json:"full_tunnel"`
}

// provision генерирует пару ключей, регистрирует пира и возвращает
// готовую конфигурацию клиента.
//
// Ключ создаётся здесь, в lvpn-ctl, и на сервер уезжает только публичная
// часть. Если команду запускают на самом сервере, приватный ключ там и
// появляется - но с root-доступом это ничего не меняет. Если же управлять
// удалённо через -remote, ключ рождается на машине администратора, и
// сервер его не видит вовсе.
func provision(send sender, req provisionRequest) error {
	status, err := send(adminapi.Request{Command: adminapi.CmdStatus})
	if err != nil {
		return err
	}
	if !status.OK {
		return fmt.Errorf("сервер отказал: %s", status.Error)
	}
	if status.Status == nil {
		return fmt.Errorf("сервер не прислал сводку")
	}

	endpoint, err := resolveEndpoint(req.endpoint, status.Status.Listen)
	if err != nil {
		return err
	}

	priv, pub, err := noise.GenerateKey()
	if err != nil {
		return fmt.Errorf("генерация ключей: %w", err)
	}

	spec := adminapi.PeerSpec{
		Name:       req.name,
		PublicKey:  pub.String(),
		Address:    req.address,
		ExpiresAt:  req.expiresAt,
		QuotaBytes: req.quotaBytes,
	}
	added, err := send(adminapi.Request{Command: adminapi.CmdPeerAdd, Peer: &spec})
	if err != nil {
		return err
	}
	if !added.OK {
		return fmt.Errorf("сервер отказал: %s", added.Error)
	}

	sni := req.sni
	if sni == "" {
		sni = status.Status.TLSServerName
	}
	// Пустой sni осмыслен только при подключении по доменному имени:
	// тогда клиент возьмёт имя из адреса сам.
	if host, _, err := net.SplitHostPort(endpoint); err == nil {
		if _, isIP := parseIP(host); !isIP {
			sni = ""
		}
	}

	cfg := clientConfig{
		Server:     endpoint,
		ServerKey:  status.Status.PublicKey,
		PrivateKey: priv.String(),
		Name:       req.name,
		SNI:        sni,
		FullTunnel: req.fullTunnel,
	}

	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("кодирование конфигурации: %w", err)
	}
	data = append(data, '\n')

	if req.output == "" || req.output == "-" {
		os.Stdout.Write(data)
		fmt.Fprintln(os.Stderr, "\nВ выводе приватный ключ клиента - передавайте его защищённым каналом.")
		return nil
	}

	// Права 0600 сразу при создании: файл с приватным ключом не должен
	// даже на мгновение оказаться доступным на чтение всем.
	if err := os.WriteFile(req.output, data, 0o600); err != nil {
		return fmt.Errorf("запись %s: %w", req.output, err)
	}

	fmt.Printf("конфигурация клиента записана в %s (права 0600)\n", req.output)
	fmt.Println("передавайте файл защищённым каналом: в нём приватный ключ")
	if len(added.Peers) > 0 {
		fmt.Printf("пир добавлен: %s\n", added.Peers[0].PublicKey)
	}
	return nil
}

// resolveEndpoint выбирает адрес, который попадёт в конфигурацию клиента.
//
// Свой публичный адрес сервер не знает: снаружи он может быть за NAT или
// доступен по нескольким адресам, поэтому угадывать нельзя - но порт из
// его конфигурации взять можно.
func resolveEndpoint(given, listen string) (string, error) {
	if given == "" {
		return "", fmt.Errorf("не указан -endpoint: адрес, по которому клиенты будут подключаться (host:port)")
	}

	if _, _, err := net.SplitHostPort(given); err == nil {
		return given, nil
	}

	// Порт не указан - берём тот, что сервер слушает.
	port := strings.TrimPrefix(listen, ":")
	if idx := strings.LastIndex(listen, ":"); idx >= 0 {
		port = listen[idx+1:]
	}
	if port == "" {
		return "", fmt.Errorf("в -endpoint не указан порт, и определить его из настроек сервера не удалось")
	}

	endpoint := net.JoinHostPort(given, port)
	if _, _, err := net.SplitHostPort(endpoint); err != nil {
		return "", fmt.Errorf("некорректный -endpoint %q", given)
	}
	return endpoint, nil
}

// parseIP сообщает, является ли строка IP-адресом.
func parseIP(host string) (net.IP, bool) {
	ip := net.ParseIP(host)
	return ip, ip != nil
}
