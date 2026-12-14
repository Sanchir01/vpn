package pg

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Sanchir01/vpn/internal/awg"
	"github.com/Sanchir01/vpn/internal/feature/user"
	"github.com/Sanchir01/vpn/internal/pq"
)

func TestPQIdentityAndPeerPSK(t *testing.T) {
	pool := testDB(t)
	ctx := context.Background()
	if _, err := provider(t, pool).Up(ctx); err != nil {
		t.Fatal(err)
	}

	// Ключ сервера создаётся один раз и дальше не меняется.
	repo := NewPQIdentityRepo(pool)
	first, err := repo.GetOrCreate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	second, err := repo.GetOrCreate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if first.Public().Fingerprint() != second.Public().Fingerprint() {
		t.Fatal("PQ-ключ сервера изменился при повторном запуске")
	}

	// Ключ, восстановленный из БД, делает рабочий обмен.
	req, ck, err := pq.Initiate(first.Public(), []byte("x"), pq.AES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	sk, conf, err := second.Respond(req, []byte("x"))
	if err != nil || sk.PSK != ck.PSK || ck.VerifyConfirmation(conf) != nil {
		t.Fatalf("обмен с ключом из БД: %v", err)
	}

	// SetPQ заменяет PSK и помечает пир.
	users := NewUserRepo(pool)
	priv, _ := awg.GeneratePrivateKey()
	old, _ := awg.GeneratePresharedKey()
	u := user.User{
		ID: uuid.New(), Name: "pq", Enabled: true,
		AWG: &user.AWGPeer{ID: uuid.New(), PrivateKey: priv, PublicKey: priv.PublicKey(), PresharedKey: old, Address: netip.MustParsePrefix("10.8.0.2/32")},
	}
	if err := users.Create(ctx, u); err != nil {
		t.Fatal(err)
	}
	if got, _ := users.Get(ctx, u.ID); got.AWG.PQ() {
		t.Fatal("новый пир не должен быть PQ")
	}
	at := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	if err := users.SetPQ(ctx, u.ID, awg.Key(ck.PSK), "aes-256-gcm", at); err != nil {
		t.Fatal(err)
	}
	got, err := users.Get(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.AWG.PresharedKey != awg.Key(ck.PSK) || got.AWG.PQCipher != "aes-256-gcm" || !got.AWG.PQAt.Equal(at) {
		t.Fatalf("SetPQ: %+v", got.AWG)
	}
	// У пользователя без AWG-пира SetPQ — ошибка.
	vl := user.User{ID: uuid.New(), Name: "v", Enabled: true, VLESS: &user.VLESSClient{UUID: uuid.New()}}
	if err := users.Create(ctx, vl); err != nil {
		t.Fatal(err)
	}
	if err := users.SetPQ(ctx, vl.ID, awg.Key(ck.PSK), "aes-256-gcm", at); err == nil {
		t.Fatal("SetPQ без пира должен вернуть ошибку")
	}
}
