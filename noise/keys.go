// Package noise реализует рукопожатие Noise_IK_25519_ChaChaPoly_SHA256
// и симметричные сессии для дата-плейна туннеля.
//
// Транспорт (QUIC) уже даёт конфиденциальность на проводе, но не даёт
// привязки к конкретному пиру без PKI. Этот слой закрывает именно
// аутентификацию: обе стороны знают статический публичный ключ друг друга,
// как в WireGuard, и без него рукопожатие не сходится.
package noise

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"

	"golang.org/x/crypto/curve25519"
)

// KeySize - размер ключа X25519 в байтах.
const KeySize = 32

type (
	// PrivateKey - статический либо эфемерный приватный ключ X25519.
	PrivateKey [KeySize]byte
	// PublicKey - соответствующий публичный ключ X25519.
	PublicKey [KeySize]byte
)

// GenerateKey создаёт новую пару ключей X25519.
func GenerateKey() (PrivateKey, PublicKey, error) {
	var priv PrivateKey
	if _, err := rand.Read(priv[:]); err != nil {
		return PrivateKey{}, PublicKey{}, fmt.Errorf("noise: чтение энтропии: %w", err)
	}
	// Клэмпинг по RFC 7748; curve25519.X25519 делает это и сам, но
	// хранить ключ в каноничном виде удобнее.
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64

	pub, err := priv.Public()
	if err != nil {
		return PrivateKey{}, PublicKey{}, err
	}
	return priv, pub, nil
}

// Public выводит публичный ключ из приватного.
func (p PrivateKey) Public() (PublicKey, error) {
	out, err := curve25519.X25519(p[:], curve25519.Basepoint)
	if err != nil {
		return PublicKey{}, fmt.Errorf("noise: вывод публичного ключа: %w", err)
	}
	var pub PublicKey
	copy(pub[:], out)
	return pub, nil
}

// String возвращает ключ в base64 - формат, в котором ключи живут в конфигах.
func (p PrivateKey) String() string { return base64.StdEncoding.EncodeToString(p[:]) }

// String возвращает ключ в base64.
func (p PublicKey) String() string { return base64.StdEncoding.EncodeToString(p[:]) }

// MarshalText позволяет класть ключи прямо в JSON-конфиги.
func (p PublicKey) MarshalText() ([]byte, error) { return []byte(p.String()), nil }

// UnmarshalText разбирает base64-ключ из JSON-конфига.
func (p *PublicKey) UnmarshalText(text []byte) error {
	key, err := ParsePublicKey(string(text))
	if err != nil {
		return err
	}
	*p = key
	return nil
}

// MarshalText позволяет класть приватный ключ в JSON-конфиг.
func (p PrivateKey) MarshalText() ([]byte, error) { return []byte(p.String()), nil }

// UnmarshalText разбирает base64 приватного ключа из JSON-конфига.
func (p *PrivateKey) UnmarshalText(text []byte) error {
	key, err := ParsePrivateKey(string(text))
	if err != nil {
		return err
	}
	*p = key
	return nil
}

// ParsePublicKey разбирает публичный ключ из base64.
func ParsePublicKey(s string) (PublicKey, error) {
	raw, err := decodeKey(s)
	if err != nil {
		return PublicKey{}, fmt.Errorf("noise: публичный ключ: %w", err)
	}
	var pub PublicKey
	copy(pub[:], raw)
	return pub, nil
}

// ParsePrivateKey разбирает приватный ключ из base64.
func ParsePrivateKey(s string) (PrivateKey, error) {
	raw, err := decodeKey(s)
	if err != nil {
		return PrivateKey{}, fmt.Errorf("noise: приватный ключ: %w", err)
	}
	var priv PrivateKey
	copy(priv[:], raw)
	return priv, nil
}

// IsZero сообщает, что ключ не задан.
func (p PublicKey) IsZero() bool { return p == PublicKey{} }

// IsZero сообщает, что ключ не задан.
func (p PrivateKey) IsZero() bool { return p == PrivateKey{} }

func decodeKey(s string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("не base64: %w", err)
	}
	if len(raw) != KeySize {
		return nil, fmt.Errorf("ожидалось %d байт, получено %d", KeySize, len(raw))
	}
	return raw, nil
}

// dh выполняет X25519 и отбраковывает точки малого порядка: curve25519.X25519
// возвращает ошибку, если общий секрет получился нулевым.
func dh(priv PrivateKey, pub PublicKey) ([KeySize]byte, error) {
	out, err := curve25519.X25519(priv[:], pub[:])
	if err != nil {
		return [KeySize]byte{}, errors.New("noise: некорректная точка X25519")
	}
	var shared [KeySize]byte
	copy(shared[:], out)
	return shared, nil
}
