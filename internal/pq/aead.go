package pq

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

// Cipher — AEAD, которым защищено подтверждение обмена.
type Cipher string

const (
	ChaCha20Poly1305 Cipher = "chacha20-poly1305"
	AES256GCM        Cipher = "aes-256-gcm"
)

// Ciphers — поддерживаемые шифры, по умолчанию первый.
func Ciphers() []Cipher { return []Cipher{ChaCha20Poly1305, AES256GCM} }

// ParseCipher разбирает имя шифра; пустая строка — ChaCha20-Poly1305.
func ParseCipher(s string) (Cipher, error) {
	if s == "" {
		return ChaCha20Poly1305, nil
	}
	c := Cipher(s)
	if err := c.validate(); err != nil {
		return "", err
	}
	return c, nil
}

func (c Cipher) validate() error {
	switch c {
	case ChaCha20Poly1305, AES256GCM:
		return nil
	}
	return fmt.Errorf("%w: unknown cipher %q", ErrInvalid, string(c))
}

func (c Cipher) aead(key []byte) (cipher.AEAD, error) {
	switch c {
	case ChaCha20Poly1305:
		return chacha20poly1305.New(key)
	case AES256GCM:
		b, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(b)
	}
	return nil, c.validate()
}

// Seal шифрует plaintext ключом key (32 байта). Результат: nonce ‖ шифртекст ‖ тег.
// Nonce случайный, 96 бит: для единичных сообщений обмена этого достаточно.
func Seal(c Cipher, key, plaintext, aad []byte) ([]byte, error) {
	a, err := c.aead(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, a.NonceSize(), a.NonceSize()+len(plaintext)+a.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("pq: nonce: %w", err)
	}
	return a.Seal(nonce, nonce, plaintext, aad), nil
}

// Open — обратная операция к Seal.
func Open(c Cipher, key, sealed, aad []byte) ([]byte, error) {
	a, err := c.aead(key)
	if err != nil {
		return nil, err
	}
	if len(sealed) < a.NonceSize()+a.Overhead() {
		return nil, fmt.Errorf("%w: sealed message too short", ErrInvalid)
	}
	return a.Open(nil, sealed[:a.NonceSize()], sealed[a.NonceSize():], aad)
}
