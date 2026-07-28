// Пример встраивания ядра в собственное приложение.
//
// Показывает основной сценарий мобильного клиента: приложение само получает
// от системы туннельный дескриптор - на Android через VpnService.Builder,
// на iOS через NEPacketTunnelProvider - и передаёт его ядру. Система там же
// настраивает адрес, маршруты и DNS, поэтому настройщик сети подставляется
// пустой.
//
// Запуск (дескриптор должен быть открыт вызывающим процессом):
//
//	go run ./examples/embed -config client.json -fd 3 -mtu 1400
//
// На Linux то же самое проще сделать без дескриптора: ядро откроет TUN само,
// достаточно client.New. Этот пример именно про встраивание.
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
	"github.com/siorlamerz/lvpn/device"
	"github.com/siorlamerz/lvpn/netconf"
)

func main() {
	configPath := flag.String("config", "client.json", "конфигурация клиента")
	fd := flag.Int("fd", -1, "дескриптор туннельного устройства от системы")
	mtu := flag.Int("mtu", 1400, "MTU туннеля")
	flag.Parse()

	if err := run(*configPath, *fd, *mtu); err != nil {
		fmt.Fprintln(os.Stderr, "ошибка:", err)
		os.Exit(1)
	}
}

func run(configPath string, fd, mtu int) error {
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))

	// Конфигурация - тот же client.json, что читает штатный клиент.
	// Приложение вправе собрать её и в памяти: поля публичные.
	cfg, err := client.LoadConfig(configPath)
	if err != nil {
		return err
	}

	opts := client.Options{Logger: log}

	if fd >= 0 {
		// Дескриптор дублируется внутри, поэтому исходный можно закрыть
		// сразу после вызова - Android именно так и делает.
		dev, err := device.FromFD(fd, "tun0", mtu)
		if err != nil {
			return err
		}
		opts.Device = dev

		// Адрес, маршруты и DNS уже настроила система при создании
		// туннеля, ядру остаётся только возить пакеты.
		opts.Network = netconf.Noop{}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Run держит туннель и сам переподключается при обрывах,
	// пока не отменят контекст.
	return client.NewWithOptions(cfg, opts).Run(ctx)
}
