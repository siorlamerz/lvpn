// Команда lvpn-server поднимает серверную часть туннеля.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/siorlamerz/lvpn/internal/server"
	"github.com/siorlamerz/lvpn/internal/version"
)

func main() {
	configPath := flag.String("config", "server.json", "путь к конфигурации сервера")
	logLevel := flag.String("log-level", "info", "уровень логирования: debug, info, warn, error")
	showKey := flag.Bool("show-key", false, "напечатать публичный ключ сервера и выйти")
	showVersion := flag.Bool("version", false, "показать версию и выйти")
	flag.Parse()

	if *showVersion {
		version.Print("lvpn-server")
		return
	}

	if err := run(*configPath, *logLevel, *showKey); err != nil {
		fmt.Fprintln(os.Stderr, "ошибка:", err)
		os.Exit(1)
	}
}

func run(configPath, logLevel string, showKey bool) error {
	level, err := parseLevel(logLevel)
	if err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	cfg, err := server.LoadConfig(configPath)
	if err != nil {
		return err
	}

	srv, err := server.New(cfg, configPath, log)
	if err != nil {
		return err
	}

	if showKey {
		fmt.Println(srv.PublicKey())
		return nil
	}

	// Первый сигнал останавливает туннель штатно, второй прерывает процесс,
	// если штатная остановка вдруг подвиснет.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go watchReload(ctx, srv, log)

	return srv.Run(ctx)
}

// watchReload перечитывает конфигурацию по SIGHUP - привычный для демонов
// способ подхватить изменения, не разрывая работающие подключения.
func watchReload(ctx context.Context, srv *server.Server, log *slog.Logger) {
	hangup := make(chan os.Signal, 1)
	signal.Notify(hangup, syscall.SIGHUP)
	defer signal.Stop(hangup)

	for {
		select {
		case <-ctx.Done():
			return
		case <-hangup:
			if err := srv.Reload(); err != nil {
				log.Warn("не удалось перечитать конфигурацию", "error", err)
			}
		}
	}
}

func parseLevel(s string) (slog.Level, error) {
	var level slog.Level
	if err := level.UnmarshalText([]byte(s)); err != nil {
		return 0, fmt.Errorf("неизвестный уровень логирования %q", s)
	}
	return level, nil
}
