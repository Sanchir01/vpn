// Package user — пользователи VPN. У пользователя может быть AWG-пир и/или
// VLESS-клиент; сервис держит БД, туннель AWG и Xray согласованными.
package user

import (
	"errors"
	"net/netip"
	"time"

	"github.com/google/uuid"

	"github.com/Sanchir01/vpn/internal/awg"
	"github.com/Sanchir01/vpn/internal/xray"
)

var (
	ErrNotFound     = errors.New("user not found")
	ErrAddressTaken = errors.New("awg address already taken")
	ErrInvalidInput = errors.New("invalid input")
	// ErrNoProtocol — у пользователя не включён запрошенный протокол.
	ErrNoProtocol = errors.New("protocol is not configured for this user")
)

// Protocol — протокол подключения.
type Protocol string

const (
	AWG   Protocol = "awg"
	VLESS Protocol = "vless"
)

// User — клиент VPN.
type User struct {
	ID        uuid.UUID
	Name      string
	Enabled   bool
	CreatedAt time.Time
	LastSeen  *time.Time   // последнее использование VPN; nil — ещё ни разу
	AWG       *AWGPeer     // nil — у пользователя нет AWG
	VLESS     *VLESSClient // nil — у пользователя нет VLESS
}

// AWGPeer — ключи и адрес пользователя в туннеле AmneziaWG.
type AWGPeer struct {
	ID           uuid.UUID
	PublicKey    awg.Key
	PrivateKey   awg.Key
	PresharedKey awg.Key
	Address      netip.Prefix
	// PQCipher — AEAD постквантового обмена, из которого получен PresharedKey; пусто — PSK
	// сгенерирован сервером случайно и отдаётся в .conf. PQAt — время обмена.
	PQCipher string
	PQAt     time.Time
}

// PQ сообщает, что PresharedKey пира получен из гибридного обмена X25519 + ML-KEM-768.
func (p AWGPeer) PQ() bool { return p.PQCipher != "" }

func (p AWGPeer) spec() awg.PeerSpec {
	return awg.PeerSpec{PublicKey: p.PublicKey, PresharedKey: p.PresharedKey, AllowedIP: p.Address}
}

// VLESSClient — учётная запись пользователя в Xray.
type VLESSClient struct {
	UUID uuid.UUID
}

// xrayEmail — ключ пользователя в Xray (по нему же считается статистика).
func (u User) xrayEmail() string { return u.ID.String() }

func (u User) xrayUser() xray.User {
	return xray.User{Email: u.xrayEmail(), UUID: u.VLESS.UUID.String()}
}

// Stats — живая статистика пользователя. Поле nil, если протокола нет.
type Stats struct {
	AWG   *AWGStats
	VLESS *VLESSStats
}

type AWGStats struct {
	Endpoint      string
	LastHandshake time.Time
	RxBytes       int64
	TxBytes       int64
	// Online — handshake был недавно (WireGuard обновляет его каждые ~2 минуты).
	Online bool
}

type VLESSStats struct {
	// Счётчики с момента запуска Xray.
	UplinkBytes   int64
	DownlinkBytes int64
}
