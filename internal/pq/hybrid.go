// Package pq — постквантовый гибридный обмен ключами для VPN.
//
// Схема: X25519 + ML-KEM-768 (FIPS 203), оба общих секрета смешиваются через
// HKDF-SHA-384. Результат — 32-байтовый ключ, который кладётся в PresharedKey
// пира AmneziaWG. WireGuard подмешивает PSK в Noise-рукопожатие, поэтому трафик,
// записанный сегодня, не расшифруется будущим квантовым компьютером, даже если
// он сломает Curve25519: для этого нужно сломать ещё и ML-KEM.
//
// Гибрид безопасен, пока стоек хотя бы один из двух компонентов.
//
// Протокол (клиент знает долговременный публичный ключ сервера):
//
//	клиент: eph ← X25519.Generate; ssX = X25519(eph, srvX); (ssPQ, ct) = ML-KEM.Encaps(srvKEM)
//	клиент → сервер: eph.Public, ct, cipher
//	сервер: ssX = X25519(srvX, eph.Public); ssPQ = ML-KEM.Decaps(ct)
//	оба:    prk = HKDF-Extract(SHA-384, salt=label, ikm=ssPQ ‖ ssX)
//	        psk, confirm = HKDF-Expand(prk, label ‖ transcript)
//	сервер → клиент: AEAD(confirm, "server confirm", aad=transcript)
//
// transcript — SHA-384 от всех публичных значений обмена, контекста и шифра,
// поэтому подмена любого поля даёт другие ключи, а подтверждение не сойдётся.
// AEAD в подтверждении — ChaCha20-Poly1305 или AES-256-GCM по выбору клиента.
package pq

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
)

// Version — метка версии протокола; входит в salt и transcript.
const Version = "vpn-pq/v1"

const (
	X25519Size          = 32
	MLKEMPublicSize     = mlkem.EncapsulationKeySize768
	MLKEMCiphertextSize = mlkem.CiphertextSize768
	MLKEMSeedSize       = mlkem.SeedSize
	// PSKSize — размер PresharedKey AmneziaWG/WireGuard.
	PSKSize = 32
)

var (
	// ErrInvalid — вход обмена некорректен (длина, точка малого порядка и т. п.).
	ErrInvalid = errors.New("pq: invalid input")
	// ErrConfirmation — подтверждение сервера не прошло: ключи у сторон разные.
	ErrConfirmation = errors.New("pq: key confirmation failed")
)

// PublicKey — долговременный публичный ключ сервера.
type PublicKey struct {
	X25519 []byte // 32 байта
	MLKEM  []byte // ML-KEM-768 encapsulation key, 1184 байта
}

// ParsePublicKey проверяет размеры и валидность обеих частей ключа.
func ParsePublicKey(x25519, mlkemKey []byte) (PublicKey, error) {
	if _, err := ecdh.X25519().NewPublicKey(x25519); err != nil {
		return PublicKey{}, fmt.Errorf("%w: x25519 public key: %v", ErrInvalid, err)
	}
	if _, err := mlkem.NewEncapsulationKey768(mlkemKey); err != nil {
		return PublicKey{}, fmt.Errorf("%w: ml-kem public key: %v", ErrInvalid, err)
	}
	return PublicKey{X25519: append([]byte(nil), x25519...), MLKEM: append([]byte(nil), mlkemKey...)}, nil
}

// Fingerprint — SHA-256 от обеих частей ключа в hex. Администратор сверяет его
// с тем, что показал сервер при старте, чтобы клиент не принял чужой ключ.
func (p PublicKey) Fingerprint() string {
	h := sha256.New()
	h.Write([]byte(Version + " public key"))
	writeField(h, p.X25519)
	writeField(h, p.MLKEM)
	return hex.EncodeToString(h.Sum(nil))
}

// ServerKey — долговременная гибридная ключевая пара сервера.
type ServerKey struct {
	x   *ecdh.PrivateKey
	kem *mlkem.DecapsulationKey768
}

// GenerateServerKey создаёт новую пару X25519 + ML-KEM-768.
func GenerateServerKey() (*ServerKey, error) {
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("pq: generate x25519: %w", err)
	}
	kem, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, fmt.Errorf("pq: generate ml-kem: %w", err)
	}
	return &ServerKey{x: x, kem: kem}, nil
}

// ServerKeyFromBytes восстанавливает пару из приватного X25519 (32 байта)
// и seed ML-KEM (64 байта, формат FIPS 203 d‖z).
func ServerKeyFromBytes(x25519Private, mlkemSeed []byte) (*ServerKey, error) {
	x, err := ecdh.X25519().NewPrivateKey(x25519Private)
	if err != nil {
		return nil, fmt.Errorf("%w: x25519 private key: %v", ErrInvalid, err)
	}
	kem, err := mlkem.NewDecapsulationKey768(mlkemSeed)
	if err != nil {
		return nil, fmt.Errorf("%w: ml-kem seed: %v", ErrInvalid, err)
	}
	return &ServerKey{x: x, kem: kem}, nil
}

// Bytes возвращает секретные части для хранения: приватный X25519 и seed ML-KEM.
func (k *ServerKey) Bytes() (x25519Private, mlkemSeed []byte) {
	return k.x.Bytes(), k.kem.Bytes()
}

// Public возвращает публичный ключ сервера.
func (k *ServerKey) Public() PublicKey {
	return PublicKey{X25519: k.x.PublicKey().Bytes(), MLKEM: k.kem.EncapsulationKey().Bytes()}
}

// Request — сообщение клиента серверу.
type Request struct {
	Cipher          Cipher
	ClientX25519    []byte // эфемерный публичный ключ клиента, 32 байта
	MLKEMCiphertext []byte // 1088 байт
}

// Keys — результат обмена. PSK идёт в PresharedKey пира.
type Keys struct {
	PSK        [PSKSize]byte
	cipher     Cipher
	confirm    [32]byte
	transcript []byte
}

// Initiate — сторона клиента. info привязывает ключи к контексту (например, ID пользователя).
func Initiate(server PublicKey, info []byte, c Cipher) (Request, *Keys, error) {
	if err := c.validate(); err != nil {
		return Request{}, nil, err
	}
	srvX, err := ecdh.X25519().NewPublicKey(server.X25519)
	if err != nil {
		return Request{}, nil, fmt.Errorf("%w: server x25519: %v", ErrInvalid, err)
	}
	ek, err := mlkem.NewEncapsulationKey768(server.MLKEM)
	if err != nil {
		return Request{}, nil, fmt.Errorf("%w: server ml-kem: %v", ErrInvalid, err)
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return Request{}, nil, fmt.Errorf("pq: generate ephemeral: %w", err)
	}
	ssX, err := eph.ECDH(srvX)
	if err != nil {
		return Request{}, nil, fmt.Errorf("%w: x25519: %v", ErrInvalid, err)
	}
	ssPQ, ct := ek.Encapsulate()

	req := Request{Cipher: c, ClientX25519: eph.PublicKey().Bytes(), MLKEMCiphertext: ct}
	keys, err := derive(ssPQ, ssX, server, req, info)
	return req, keys, err
}

// Respond — сторона сервера. Возвращает ключи и подтверждение для клиента.
func (k *ServerKey) Respond(req Request, info []byte) (*Keys, []byte, error) {
	if err := req.Cipher.validate(); err != nil {
		return nil, nil, err
	}
	if len(req.MLKEMCiphertext) != MLKEMCiphertextSize {
		return nil, nil, fmt.Errorf("%w: ml-kem ciphertext must be %d bytes", ErrInvalid, MLKEMCiphertextSize)
	}
	cliX, err := ecdh.X25519().NewPublicKey(req.ClientX25519)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: client x25519: %v", ErrInvalid, err)
	}
	ssX, err := k.x.ECDH(cliX)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: x25519: %v", ErrInvalid, err)
	}
	// Повреждённый шифртекст ML-KEM не даёт ошибки (implicit rejection): ключ просто
	// получится другим, и клиент увидит это по подтверждению.
	ssPQ, err := k.kem.Decapsulate(req.MLKEMCiphertext)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: ml-kem: %v", ErrInvalid, err)
	}
	keys, err := derive(ssPQ, ssX, k.Public(), req, info)
	if err != nil {
		return nil, nil, err
	}
	conf, err := keys.confirmation()
	if err != nil {
		return nil, nil, err
	}
	return keys, conf, nil
}

// VerifyConfirmation (клиент) проверяет, что сервер получил те же ключи.
func (k *Keys) VerifyConfirmation(conf []byte) error {
	pt, err := Open(k.cipher, k.confirm[:], conf, k.transcript)
	if err != nil || string(pt) != confirmText {
		return ErrConfirmation
	}
	return nil
}

const confirmText = Version + " server confirm"

func (k *Keys) confirmation() ([]byte, error) {
	return Seal(k.cipher, k.confirm[:], []byte(confirmText), k.transcript)
}

// derive смешивает оба секрета: ключ безопасен, пока цел хотя бы один из них.
func derive(ssPQ, ssX []byte, server PublicKey, req Request, info []byte) (*Keys, error) {
	th := sha512.New384()
	th.Write([]byte(Version + " transcript"))
	writeField(th, info)
	writeField(th, []byte(req.Cipher))
	writeField(th, server.X25519)
	writeField(th, server.MLKEM)
	writeField(th, req.ClientX25519)
	writeField(th, req.MLKEMCiphertext)
	transcript := th.Sum(nil)

	ikm := make([]byte, 0, len(ssPQ)+len(ssX))
	ikm = append(ikm, ssPQ...) // порядок как в X25519MLKEM768 из TLS: сначала ML-KEM
	ikm = append(ikm, ssX...)
	prk, err := hkdf.Extract(sha512.New384, ikm, []byte(Version+" hybrid X25519+ML-KEM-768"))
	if err != nil {
		return nil, fmt.Errorf("pq: hkdf extract: %w", err)
	}

	k := &Keys{cipher: req.Cipher, transcript: transcript}
	for _, o := range []struct {
		label string
		dst   []byte
	}{{"psk", k.PSK[:]}, {"confirm", k.confirm[:]}} {
		out, err := hkdf.Expand(sha512.New384, prk, Version+" "+o.label+string(transcript), len(o.dst))
		if err != nil {
			return nil, fmt.Errorf("pq: hkdf expand: %w", err)
		}
		copy(o.dst, out)
	}
	return k, nil
}

type byteWriter interface{ Write([]byte) (int, error) }

// writeField пишет поле с префиксом длины — разные разбиения не дадут одинаковый хеш.
func writeField(w byteWriter, b []byte) {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(b)))
	_, _ = w.Write(l[:])
	_, _ = w.Write(b)
}
