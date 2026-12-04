package awg

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"

	"golang.org/x/crypto/curve25519"
)

// KeySize — длина ключей Curve25519 (WireGuard/AmneziaWG).
const KeySize = 32

// Key — приватный, публичный или preshared ключ.
// В конфигах клиентов ключи пишутся в base64, в UAPI устройства — в hex.
type Key [KeySize]byte

// GeneratePrivateKey создаёт приватный ключ X25519 с "clamping" как в wg genkey.
func GeneratePrivateKey() (Key, error) {
	var k Key
	if _, err := rand.Read(k[:]); err != nil {
		return Key{}, fmt.Errorf("generate private key: %w", err)
	}
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	return k, nil
}

// GeneratePresharedKey создаёт случайный preshared ключ (дополнительная симметричная защита).
func GeneratePresharedKey() (Key, error) {
	var k Key
	if _, err := rand.Read(k[:]); err != nil {
		return Key{}, fmt.Errorf("generate preshared key: %w", err)
	}
	return k, nil
}

// PublicKey вычисляет публичный ключ для приватного.
func (k Key) PublicKey() Key {
	var pub Key
	curve25519.ScalarBaseMult((*[32]byte)(&pub), (*[32]byte)(&k))
	return pub
}

// String возвращает base64 (формат .conf и `awg genkey`).
func (k Key) String() string { return base64.StdEncoding.EncodeToString(k[:]) }

// Hex возвращает hex (формат UAPI).
func (k Key) Hex() string { return hex.EncodeToString(k[:]) }

// ParseKey разбирает ключ в base64.
func ParseKey(s string) (Key, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return Key{}, fmt.Errorf("parse key: %w", err)
	}
	if len(b) != KeySize {
		return Key{}, fmt.Errorf("parse key: want %d bytes, got %d", KeySize, len(b))
	}
	var k Key
	copy(k[:], b)
	return k, nil
}

// ParseHexKey разбирает ключ в hex (из вывода UAPI).
func ParseHexKey(s string) (Key, error) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return Key{}, fmt.Errorf("parse hex key: %w", err)
	}
	if len(b) != KeySize {
		return Key{}, fmt.Errorf("parse hex key: want %d bytes, got %d", KeySize, len(b))
	}
	var k Key
	copy(k[:], b)
	return k, nil
}
