// Команда lvpn-keygen генерирует статическую пару ключей X25519.
//
// Приватный ключ идёт в поле private_key своего конфига, публичный -
// собеседнику: клиенту в server_key, серверу в список peers.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/statamirov/lvpn/noise"
)

func main() {
	quiet := flag.Bool("quiet", false, "печатать только приватный ключ")
	flag.Parse()

	priv, pub, err := noise.GenerateKey()
	if err != nil {
		fmt.Fprintln(os.Stderr, "ошибка:", err)
		os.Exit(1)
	}

	if *quiet {
		fmt.Println(priv)
		return
	}

	fmt.Printf("private_key: %s\n", priv)
	fmt.Printf("public_key:  %s\n", pub)
}
