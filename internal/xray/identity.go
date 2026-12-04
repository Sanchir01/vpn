// Package xray управляет сервером Xray (VLESS + REALITY + XTLS-Vision):
// генерирует его конфиг, запускает процесс и меняет пользователей через gRPC API.
package xray

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
)

// Identity — постоянные параметры REALITY сервера. Менять нельзя: публичный ключ
// и shortId зашиты во все выданные vless://-ссылки.
type Identity struct {
	PrivateKey [32]byte
	ShortID    string
}

// GenerateIdentity создаёт ключ X25519 (как `xray x25519`) и случайный shortId.
func GenerateIdentity() (Identity, error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return Identity{}, fmt.Errorf("xray: generate key: %w", err)
	}
	sid := make([]byte, 8)
	if _, err := rand.Read(sid); err != nil {
		return Identity{}, fmt.Errorf("xray: generate short id: %w", err)
	}
	var id Identity
	copy(id.PrivateKey[:], k.Bytes())
	id.ShortID = hex.EncodeToString(sid)
	return id, nil
}

// PrivateKeyString — приватный ключ в формате конфига Xray (base64 RawURL).
func (id Identity) PrivateKeyString() string {
	return base64.RawURLEncoding.EncodeToString(id.PrivateKey[:])
}

// PublicKey — публичный ключ для клиента (параметр pbk в ссылке, "password" в новых версиях Xray).
func (id Identity) PublicKey() string {
	k, err := ecdh.X25519().NewPrivateKey(id.PrivateKey[:])
	if err != nil {
		// Невозможно: длина ключа фиксирована.
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes())
}

// Validate проверяет shortId: hex чётной длины до 16 символов (требование REALITY).
func (id Identity) Validate() error {
	if len(id.ShortID) > 16 || len(id.ShortID)%2 != 0 {
		return errors.New("xray: short id must be hex of even length up to 16")
	}
	if _, err := hex.DecodeString(id.ShortID); err != nil {
		return fmt.Errorf("xray: short id: %w", err)
	}
	return nil
}

// ParsePrivateKey разбирает ключ в формате Xray (base64 RawURL, допускается и обычный base64).
func ParsePrivateKey(s string) ([32]byte, error) {
	var k [32]byte
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		b, err = base64.StdEncoding.DecodeString(s)
	}
	if err != nil {
		return k, fmt.Errorf("xray: parse private key: %w", err)
	}
	if len(b) != len(k) {
		return k, fmt.Errorf("xray: parse private key: want %d bytes, got %d", len(k), len(b))
	}
	copy(k[:], b)
	return k, nil
}
