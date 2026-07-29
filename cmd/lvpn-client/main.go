// Команда lvpn-client подключается к серверу и поднимает туннель.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/siorlamerz/lvpn/client"
	"github.com/siorlamerz/lvpn/internal/version"
)

func main() {
	configPath := flag.String("config", "client.json", "путь к конфигурации клиента")
	logLevel := flag.String("log-level", "info", "уровень логирования: debug, info, warn, error")
	server := flag.String("server", "", "адрес сервера host:port (переопределяет конфиг)")
	full := flag.Bool("full-tunnel", false, "завернуть в туннель весь трафик")
	showVersion := flag.Bool("version", false, "показать версию и выйти")
	flag.Parse()

	if *showVersion {
		version.Print("lvpn-client")
		return
	}

	if err := run(*configPath, *logLevel, *server, *full); err != nil {
		fmt.Fprintln(os.Stderr, "ошибка:", err)
		os.Exit(1)
	}
}

func run(configPath, logLevel, serverAddr string, fullTunnel bool) error {
	level, err := parseLevel(logLevel)
	if err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	cfg, err := client.LoadConfig(configPath)
	if err != nil {
		return err
	}
	if serverAddr != "" {
		cfg.Server = serverAddr
	}
	if fullTunnel {
		cfg.FullTunnel = true
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	return client.New(cfg, log).Run(ctx)
}

func parseLevel(s string) (slog.Level, error) {
	var level slog.Level
	if err := level.UnmarshalText([]byte(s)); err != nil {
		return 0, fmt.Errorf("неизвестный уровень логирования %q", s)
	}
	return level, nil
}
