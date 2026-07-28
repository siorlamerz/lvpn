// Package transport собирает параметры QUIC и TLS для обеих сторон туннеля.
//
// TLS здесь выполняет роль транспортной обёртки, а не источника доверия:
// сервер поднимается на самоподписанном сертификате, а личность пира
// проверяется рукопожатием Noise по закреплённому статическому ключу.
// Так мы обходимся без PKI и не зависим от срока действия сертификата.
package transport

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/statamirov/lvpn/proto"
)

// MaxIdleTimeout - через сколько тишины QUIC признаёт соединение мёртвым.
const MaxIdleTimeout = 30 * time.Second

// KeepAlivePeriod - период PING-кадров QUIC, удерживающих NAT-биндинг.
const KeepAlivePeriod = 10 * time.Second

// QUICConfig - общие параметры соединения для клиента и сервера.
func QUICConfig() *quic.Config {
	return &quic.Config{
		// Дата-плейн живёт на датаграммах RFC 9221: они не переспрашиваются
		// при потере, что для туннеля правильно - ретрансмиссией займётся
		// протокол внутри туннеля, а не мы.
		EnableDatagrams: true,
		MaxIdleTimeout:  MaxIdleTimeout,
		KeepAlivePeriod: KeepAlivePeriod,
		// Нужен ровно один управляющий поток - на нём идёт рукопожатие.
		MaxIncomingStreams:    4,
		MaxIncomingUniStreams: 0,
	}
}

// DefaultServerName подставляется в сертификат, если имя не задано.
// Нейтральное значение лучше говорящего: сертификат не виден пассивному
// DPI (в QUIC он едет под ключами TLS 1.3), но выдаст себя при активном
// пробинге, когда сервер опрашивают напрямую.
const DefaultServerName = "localhost"

// ServerTLS выпускает эфемерный самоподписанный сертификат на время работы
// процесса. Клиент его не проверяет - доверие строится на ключе Noise, -
// поэтому имя влияет только на то, что увидит активный пробинг.
func ServerTLS(serverName string) (*tls.Config, error) {
	if serverName == "" {
		serverName = DefaultServerName
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("transport: генерация ключа сертификата: %w", err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("transport: серийный номер: %w", err)
	}

	template := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: serverName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{serverName},
	}

	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("transport: выпуск сертификата: %w", err)
	}

	return &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  key,
		}},
		NextProtos: []string{proto.ALPN},
		MinVersion: tls.VersionTLS13,
	}, nil
}

// ClientTLS отключает проверку сертификата осознанно: доверие строится не на
// цепочке X.509, а на статическом ключе сервера, закреплённом в конфиге
// клиента. Без верного ключа рукопожатие Noise не сойдётся, и подменивший
// TLS-сертификат посредник дальше не пройдёт.
//
// serverName уезжает в ClientHello как SNI - открытым текстом, доступным
// любому DPI. Пустое значение означает ClientHello без SNI: в дикой природе
// такого почти не бывает, и само по себе это заметный признак.
func ClientTLS(serverName string) *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // аутентификация вынесена в Noise IK
		ServerName:         serverName,
		NextProtos:         []string{proto.ALPN},
		MinVersion:         tls.VersionTLS13,
	}
}
