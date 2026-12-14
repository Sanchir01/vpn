package user

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Sanchir01/vpn/internal/awg"
	"github.com/Sanchir01/vpn/internal/pq"
)

// specTunnel запоминает последнюю PeerSpec, применённую к туннелю.
type specTunnel struct {
	*awg.NoopTunnel
	last map[awg.Key]awg.PeerSpec
}

func (t *specTunnel) AddPeer(p awg.PeerSpec) error {
	t.last[p.PublicKey] = p
	return t.NoopTunnel.AddPeer(p)
}

func newPQFixture(t *testing.T) (fixture, *specTunnel, pq.PublicKey) {
	t.Helper()
	f := newFixture(t)
	key, err := pq.GenerateServerKey()
	if err != nil {
		t.Fatal(err)
	}
	st := &specTunnel{NoopTunnel: f.tunnel, last: map[awg.Key]awg.PeerSpec{}}
	f.svc.d.PQ, f.svc.d.Tunnel = key, st
	return f, st, key.Public()
}

func TestPQEnrollReplacesPSK(t *testing.T) {
	ctx := context.Background()
	f, tun, pub := newPQFixture(t)
	u, err := f.svc.Create(ctx, CreateInput{Name: "laptop", Protocols: []Protocol{AWG}})
	if err != nil {
		t.Fatal(err)
	}
	oldPSK := u.AWG.PresharedKey
	if u.AWG.PQ() {
		t.Fatal("новый пир не должен быть PQ")
	}
	if conf, _ := f.svc.AWGConfig(ctx, u.ID); !strings.Contains(conf, "\nPresharedKey = "+oldPSK.String()) {
		t.Fatalf("до обмена в .conf должен быть случайный PSK:\n%s", conf)
	}

	for _, cipher := range pq.Ciphers() {
		req, keys, err := pq.Initiate(pub, pqInfo(u.ID), cipher)
		if err != nil {
			t.Fatal(err)
		}
		res, err := f.svc.PQEnroll(ctx, u.ID, PQEnrollInput{
			Cipher: string(cipher), ClientX25519: req.ClientX25519, MLKEMCiphertext: req.MLKEMCiphertext,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := keys.VerifyConfirmation(res.Confirmation); err != nil {
			t.Fatalf("%s: %v", cipher, err)
		}

		got, _ := f.svc.Get(ctx, u.ID)
		if !got.AWG.PQ() || got.AWG.PQCipher != string(cipher) || got.AWG.PQAt.IsZero() {
			t.Fatalf("%s: пир не помечен как PQ: %+v", cipher, got.AWG)
		}
		if got.AWG.PresharedKey != awg.Key(keys.PSK) || got.AWG.PresharedKey == oldPSK {
			t.Fatalf("%s: PSK в БД не равен выведенному клиентом", cipher)
		}
		if tun.last[got.AWG.PublicKey].PresharedKey != awg.Key(keys.PSK) {
			t.Fatalf("%s: новый PSK не применён в туннеле", cipher)
		}
		oldPSK = got.AWG.PresharedKey // следующая итерация — ротация
	}

	conf, err := f.svc.AWGConfig(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(conf, "\nPresharedKey = ") || strings.Contains(conf, oldPSK.String()) {
		t.Fatalf("PQ-ключ не должен попадать в .conf:\n%s", conf)
	}
}

func TestPQEnrollRejectsBadRequests(t *testing.T) {
	ctx := context.Background()
	f, _, pub := newPQFixture(t)
	both, _ := f.svc.Create(ctx, CreateInput{Name: "both"})
	vlessOnly, _ := f.svc.Create(ctx, CreateInput{Name: "vless", Protocols: []Protocol{VLESS}})
	req, _, _ := pq.Initiate(pub, pqInfo(both.ID), pq.ChaCha20Poly1305)
	good := PQEnrollInput{ClientX25519: req.ClientX25519, MLKEMCiphertext: req.MLKEMCiphertext}

	if _, err := f.svc.PQEnroll(ctx, vlessOnly.ID, good); !errors.Is(err, ErrNoProtocol) {
		t.Errorf("пользователь без AWG: %v", err)
	}
	bad := good
	bad.Cipher = "rot13"
	if _, err := f.svc.PQEnroll(ctx, both.ID, bad); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("неизвестный шифр: %v", err)
	}
	bad = good
	bad.MLKEMCiphertext = bad.MLKEMCiphertext[:10]
	if _, err := f.svc.PQEnroll(ctx, both.ID, bad); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("короткий шифртекст: %v", err)
	}
	if got, _ := f.svc.Get(ctx, both.ID); got.AWG.PQ() {
		t.Fatal("после отказа пир не должен стать PQ")
	}

	// Обмен, привязанный к одному пользователю, нельзя «переиграть» на другого:
	// подтверждение не сойдётся, клиент увидит это и не поставит ключ.
	other, _ := f.svc.Create(ctx, CreateInput{Name: "other", Protocols: []Protocol{AWG}})
	req2, keys2, _ := pq.Initiate(pub, pqInfo(both.ID), pq.ChaCha20Poly1305)
	res, err := f.svc.PQEnroll(ctx, other.ID, PQEnrollInput{ClientX25519: req2.ClientX25519, MLKEMCiphertext: req2.MLKEMCiphertext})
	if err != nil {
		t.Fatal(err)
	}
	if err := keys2.VerifyConfirmation(res.Confirmation); !errors.Is(err, pq.ErrConfirmation) {
		t.Fatalf("обмен другого пользователя принят: %v", err)
	}
}

func TestPQDisabled(t *testing.T) {
	f := newFixture(t)
	if _, err := f.svc.PQServerKey(); !errors.Is(err, ErrPQDisabled) {
		t.Fatalf("PQServerKey: %v", err)
	}
	if _, err := f.svc.PQEnroll(context.Background(), [16]byte{}, PQEnrollInput{}); !errors.Is(err, ErrPQDisabled) {
		t.Fatalf("PQEnroll: %v", err)
	}
}
