// Команда lvpn-ctl управляет списком доступа работающего сервера.
//
// Два режима подключения. Локальный - через unix-сокет сервера, права на
// файл и есть авторизация. Удалённый - по туннелю с ключом пира, у которого
// роль администратора; так провижинингом может заниматься внешний сервис.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/siorlamerz/lvpn/client"
	"github.com/siorlamerz/lvpn/internal/adminapi"
	"github.com/siorlamerz/lvpn/internal/server"
	"github.com/siorlamerz/lvpn/internal/version"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "ошибка:", err)
		os.Exit(1)
	}
}

func usage() string {
	return strings.TrimSpace(`
Использование: lvpn-ctl [флаги] <команда>

Команды:
  peer new       создать пира и выдать готовый конфиг клиента
  peer add       добавить пира по готовому публичному ключу
  peer renew     продлить подписку, сменить лимит трафика
  peer remove    удалить пира
  peer list      показать всех пиров
  status         сводка по серверу

Подключение:
  -socket PATH   локальный сокет сервера (по умолчанию ` + server.DefaultAdminSocket + `)
  -remote PATH   конфиг клиента-администратора для управления по туннелю
  -version       показать версию и выйти

Примеры:
  lvpn-ctl peer list
  lvpn-ctl peer new -name phone -endpoint vpn.example.com -o phone.json
  lvpn-ctl peer new -name gost -endpoint 1.2.3.4:443 -expires 720h -quota 100GB
  lvpn-ctl peer add -name phone -key <публичный ключ>
  lvpn-ctl peer add -name gost -key <ключ> -expires 720h -quota 100GB
  lvpn-ctl peer renew -key <ключ> -expires 720h -reset-usage
  lvpn-ctl peer remove -key <публичный ключ>
  lvpn-ctl -remote admin.json peer list
`)
}

func run(args []string) error {
	flags := flag.NewFlagSet("lvpn-ctl", flag.ContinueOnError)
	flags.Usage = func() { fmt.Fprintln(os.Stderr, usage()) }

	socket := flags.String("socket", server.DefaultAdminSocket, "unix-сокет сервера")
	remote := flags.String("remote", "", "конфиг клиента-администратора для управления по туннелю")
	asJSON := flags.Bool("json", false, "выводить ответ как JSON")
	showVersion := flags.Bool("version", false, "показать версию и выйти")

	if err := flags.Parse(args); err != nil {
		return err
	}

	if *showVersion {
		version.Print("lvpn-ctl")
		return nil
	}

	rest := flags.Args()

	// peer new идёт своим путём: ему нужно несколько обменов с сервером
	// и вывод не ответа, а готовой конфигурации.
	if len(rest) >= 2 && rest[0] == "peer" && rest[1] == "new" {
		req, err := parseProvision(rest[2:])
		if err != nil {
			return err
		}
		return provision(newSender(*socket, *remote), req)
	}

	req, err := parseCommand(rest)
	if err != nil {
		return err
	}

	resp, err := send(*socket, *remote, req)
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("сервер отказал: %s", resp.Error)
	}

	return report(resp, req.Command, *asJSON)
}

// parseCommand разбирает подкоманду и её флаги.
func parseCommand(args []string) (adminapi.Request, error) {
	if len(args) == 0 {
		return adminapi.Request{}, fmt.Errorf("не указана команда\n\n%s", usage())
	}

	switch args[0] {
	case "status":
		return adminapi.Request{Command: adminapi.CmdStatus}, nil

	case "peer":
		if len(args) < 2 {
			return adminapi.Request{}, fmt.Errorf("не указано действие: new, add, renew, remove или list")
		}
		return parsePeerCommand(args[1], args[2:])

	default:
		return adminapi.Request{}, fmt.Errorf("неизвестная команда %q\n\n%s", args[0], usage())
	}
}

func parsePeerCommand(action string, args []string) (adminapi.Request, error) {
	switch action {
	case "list":
		return adminapi.Request{Command: adminapi.CmdPeerList}, nil

	case "add":
		flags := flag.NewFlagSet("peer add", flag.ContinueOnError)
		name := flags.String("name", "", "имя пира для логов и списков")
		key := flags.String("key", "", "публичный ключ пира (обязательно)")
		address := flags.String("address", "", "закрепить виртуальный адрес")
		expires := flags.Duration("expires", 0, "срок доступа, например 720h; по умолчанию бессрочно")
		expiresAt := flags.String("expires-at", "", "момент окончания доступа в формате RFC 3339")
		quota := flags.String("quota", "", "лимит трафика, например 100GB; по умолчанию безлимит")

		if err := flags.Parse(args); err != nil {
			return adminapi.Request{}, err
		}
		if *key == "" {
			return adminapi.Request{}, fmt.Errorf("не указан -key")
		}

		deadline, err := resolveDeadline(*expires, *expiresAt)
		if err != nil {
			return adminapi.Request{}, err
		}

		spec := adminapi.PeerSpec{
			Name: *name, PublicKey: *key, Address: *address, ExpiresAt: deadline,
		}
		if *quota != "" {
			bytes, err := parseSize(*quota)
			if err != nil {
				return adminapi.Request{}, err
			}
			spec.QuotaBytes = bytes
		}
		return adminapi.Request{Command: adminapi.CmdPeerAdd, Peer: &spec}, nil

	case "renew":
		flags := flag.NewFlagSet("peer renew", flag.ContinueOnError)
		key := flags.String("key", "", "публичный ключ пира (обязательно)")
		expires := flags.Duration("expires", 0, "продлить на срок от текущего момента, например 720h")
		expiresAt := flags.String("expires-at", "", "новый момент окончания в формате RFC 3339")
		forever := flags.Bool("forever", false, "сделать доступ бессрочным")
		quota := flags.String("quota", "", "новый лимит трафика, например 100GB")
		unlimited := flags.Bool("unlimited", false, "снять лимит трафика")
		resetUsage := flags.Bool("reset-usage", false, "обнулить израсходованный трафик")

		if err := flags.Parse(args); err != nil {
			return adminapi.Request{}, err
		}
		if *key == "" {
			return adminapi.Request{}, fmt.Errorf("не указан -key")
		}
		if *forever && (*expires != 0 || *expiresAt != "") {
			return adminapi.Request{}, fmt.Errorf("-forever несовместим с -expires и -expires-at")
		}
		if *unlimited && *quota != "" {
			return adminapi.Request{}, fmt.Errorf("-unlimited несовместим с -quota")
		}

		deadline, err := resolveDeadline(*expires, *expiresAt)
		if err != nil {
			return adminapi.Request{}, err
		}

		upd := adminapi.UpdateSpec{
			ExpiresAt:   deadline,
			ClearExpiry: *forever,
			ResetUsage:  *resetUsage,
		}
		switch {
		case *unlimited:
			var zero uint64
			upd.QuotaBytes = &zero
		case *quota != "":
			bytes, err := parseSize(*quota)
			if err != nil {
				return adminapi.Request{}, err
			}
			upd.QuotaBytes = &bytes
		}

		if upd.ExpiresAt == "" && !upd.ClearExpiry && upd.QuotaBytes == nil && !upd.ResetUsage {
			return adminapi.Request{}, fmt.Errorf("не указано ни одно изменение")
		}
		return adminapi.Request{Command: adminapi.CmdPeerUpdate, PublicKey: *key, Update: &upd}, nil

	case "remove":
		flags := flag.NewFlagSet("peer remove", flag.ContinueOnError)
		key := flags.String("key", "", "публичный ключ пира (обязательно)")

		if err := flags.Parse(args); err != nil {
			return adminapi.Request{}, err
		}
		if *key == "" {
			return adminapi.Request{}, fmt.Errorf("не указан -key")
		}
		return adminapi.Request{Command: adminapi.CmdPeerRemove, PublicKey: *key}, nil

	default:
		return adminapi.Request{}, fmt.Errorf("неизвестное действие %q: ожидается new, add, renew, remove или list", action)
	}
}

// sender отправляет команду выбранным каналом.
type sender func(adminapi.Request) (adminapi.Response, error)

func newSender(socket, remoteConfig string) sender {
	return func(req adminapi.Request) (adminapi.Response, error) {
		return send(socket, remoteConfig, req)
	}
}

// parseProvision разбирает флаги peer new.
func parseProvision(args []string) (provisionRequest, error) {
	flags := flag.NewFlagSet("peer new", flag.ContinueOnError)
	name := flags.String("name", "", "имя пира")
	endpoint := flags.String("endpoint", "", "адрес сервера для клиента: host или host:port (обязательно)")
	sni := flags.String("sni", "", "имя для ClientHello; по умолчанию берётся из настроек сервера")
	address := flags.String("address", "", "закрепить виртуальный адрес")
	expires := flags.Duration("expires", 0, "срок доступа, например 720h")
	expiresAt := flags.String("expires-at", "", "момент окончания доступа в формате RFC 3339")
	quota := flags.String("quota", "", "лимит трафика, например 100GB")
	fullTunnel := flags.Bool("full-tunnel", false, "включить полный туннель в конфигурации клиента")
	output := flags.String("o", "", "записать конфигурацию в файл (по умолчанию вывод на экран)")

	if err := flags.Parse(args); err != nil {
		return provisionRequest{}, err
	}
	if *endpoint == "" {
		return provisionRequest{}, fmt.Errorf("не указан -endpoint: адрес, по которому клиенты будут подключаться")
	}

	deadline, err := resolveDeadline(*expires, *expiresAt)
	if err != nil {
		return provisionRequest{}, err
	}

	req := provisionRequest{
		name:       *name,
		endpoint:   *endpoint,
		sni:        *sni,
		address:    *address,
		expiresAt:  deadline,
		fullTunnel: *fullTunnel,
		output:     *output,
	}
	if *quota != "" {
		bytes, err := parseSize(*quota)
		if err != nil {
			return provisionRequest{}, err
		}
		req.quotaBytes = bytes
	}
	return req, nil
}

func send(socket, remoteConfig string, req adminapi.Request) (adminapi.Response, error) {
	if remoteConfig == "" {
		return adminapi.Local(socket, req)
	}

	cfg, err := client.LoadConfig(remoteConfig)
	if err != nil {
		return adminapi.Response{}, err
	}
	return adminapi.Remote(context.Background(), adminapi.RemoteConfig{
		Server:     cfg.Server,
		ServerKey:  cfg.ServerKey,
		PrivateKey: cfg.PrivateKey,
		SNI:        cfg.SNIOrDerived(),
	}, req)
}

// resolveDeadline приводит относительный и абсолютный способы задать срок
// к одному виду. На сервер уезжает абсолютный момент: часы сторон
// расходятся, и длительность означала бы разное время у каждой из них.
func resolveDeadline(expires time.Duration, expiresAt string) (string, error) {
	if expires != 0 && expiresAt != "" {
		return "", fmt.Errorf("укажите либо -expires, либо -expires-at")
	}
	switch {
	case expires != 0:
		return time.Now().Add(expires).Format(time.RFC3339), nil
	case expiresAt != "":
		if _, err := time.Parse(time.RFC3339, expiresAt); err != nil {
			return "", fmt.Errorf("-expires-at: ожидается формат RFC 3339")
		}
		return expiresAt, nil
	default:
		return "", nil
	}
}

func report(resp adminapi.Response, command string, asJSON bool) error {
	if asJSON {
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		return encoder.Encode(resp)
	}

	switch command {
	case adminapi.CmdStatus:
		return reportStatus(resp)
	case adminapi.CmdPeerRemove:
		fmt.Println("пир удалён")
		return nil
	case adminapi.CmdPeerAdd:
		fmt.Println("пир добавлен")
		return printPeers(resp.Peers)
	case adminapi.CmdPeerUpdate:
		fmt.Println("подписка обновлена")
		return printPeers(resp.Peers)
	default:
		return printPeers(resp.Peers)
	}
}

func reportStatus(resp adminapi.Response) error {
	if resp.Status == nil {
		return fmt.Errorf("сервер не прислал сводку")
	}

	out := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintf(out, "публичный ключ:\t%s\n", resp.Status.PublicKey)
	fmt.Fprintf(out, "слушает:\t%s\n", resp.Status.Listen)
	fmt.Fprintf(out, "подсеть:\t%s\n", resp.Status.Subnet)
	fmt.Fprintf(out, "адрес сервера:\t%s\n", resp.Status.Address)
	fmt.Fprintf(out, "пиров:\t%d\n", resp.Status.Peers)
	fmt.Fprintf(out, "подключено:\t%d\n", resp.Status.Connected)
	fmt.Fprintf(out, "работает:\t%s\n", resp.Status.Uptime)
	return out.Flush()
}

func printPeers(peers []adminapi.PeerView) error {
	if len(peers) == 0 {
		fmt.Println("пиров нет")
		return nil
	}

	out := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(out, "ИМЯ\tРОЛЬ\tИСТОЧНИК\tАДРЕС\tСТАТУС\tДО\tТРАФИК\tКЛЮЧ")

	for _, p := range peers {
		status := "офлайн"
		if p.Connected {
			status = "онлайн"
		}
		expires := "бессрочно"
		if p.ExpiresAt != "" {
			expires = p.ExpiresAt
		}
		address := p.Address
		if address == "" {
			address = "из пула"
		}
		name := p.Name
		if name == "" {
			name = "-"
		}

		fmt.Fprintf(out, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			name, p.Role, p.Source, address, status, expires,
			formatQuota(p.UsedBytes, p.QuotaBytes), p.PublicKey)
	}
	return out.Flush()
}
