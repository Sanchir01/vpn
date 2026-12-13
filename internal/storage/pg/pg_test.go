package pg

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/Sanchir01/vpn/internal/awg"
	"github.com/Sanchir01/vpn/internal/feature/user"
	"github.com/Sanchir01/vpn/internal/xray"
	"github.com/Sanchir01/vpn/migrations"
)

// testDB возвращает пул к ПУСТОЙ схеме. Тест стирает схему public, поэтому
// TEST_POSTGRES_DSN должен указывать на отдельную тестовую базу, например:
//
//	TEST_POSTGRES_DSN=postgres://postgres:postgres@localhost:5435/vpn_test?sslmode=disable
func testDB(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("TEST_POSTGRES_DSN не задан")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if _, err := pool.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public`); err != nil {
		t.Fatal(err)
	}
	return pool
}

func provider(t *testing.T, pool *pgxpool.Pool) *goose.Provider {
	t.Helper()
	fsys, err := fs.Sub(migrations.PG, "pg")
	if err != nil {
		t.Fatal(err)
	}
	db := stdlib.OpenDBFromPool(pool)
	t.Cleanup(func() { _ = db.Close() })
	p, err := goose.NewProvider(goose.DialectPostgres, db, fsys)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestIdentityUpgradesToAWG3: личность 1.x (до 00004) один раз получает маскировку AWG 3,
// ключ сервера сохраняется, дальше личность не меняется.
func TestIdentityUpgradesToAWG3(t *testing.T) {
	pool := testDB(t)
	ctx := context.Background()
	p := provider(t, pool)

	if _, err := p.UpTo(ctx, 3); err != nil {
		t.Fatal(err)
	}
	k, _ := awg.GeneratePrivateKey()
	if _, err := pool.Exec(ctx, `
		INSERT INTO server_identity (id, private_key, jc, jmin, jmax, s1, s2, h1, h2, h3, h4)
		VALUES (1, $1, 4, 8, 80, 20, 30, 5, 6, 7, 8)`, k.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Up(ctx); err != nil {
		t.Fatal(err)
	}

	repo := NewIdentityRepo(pool)
	first, err := repo.GetOrCreate(ctx, awg.GenerateIdentity)
	if err != nil {
		t.Fatal(err)
	}
	if first.PrivateKey != k {
		t.Fatal("ключ сервера изменился")
	}
	if first.Obfuscation.HeaderProtectionKey == (awg.Key{}) || first.Obfuscation.H1.Min == 5 {
		t.Fatalf("маскировка не обновлена: %+v", first.Obfuscation)
	}
	if err := first.Obfuscation.Validate(); err != nil {
		t.Fatal(err)
	}
	second, err := repo.GetOrCreate(ctx, awg.GenerateIdentity)
	if err != nil {
		t.Fatal(err)
	}
	if second != first {
		t.Fatal("личность изменилась при повторном запуске")
	}
}

// TestMigrationMovesPeersToUsers: пиры, созданные до 00002, становятся пользователями.
func TestMigrationMovesPeersToUsers(t *testing.T) {
	pool := testDB(t)
	ctx := context.Background()
	p := provider(t, pool)

	if _, err := p.UpTo(ctx, 1); err != nil {
		t.Fatal(err)
	}
	id := uuid.New()
	k, _ := awg.GeneratePrivateKey()
	if _, err := pool.Exec(ctx, `
		INSERT INTO peers (id, name, public_key, private_key, preshared_key, address, enabled)
		VALUES ($1, 'old', $2, $3, $3, '10.8.0.2/32', false)`, id, k.PublicKey().String(), k.String()); err != nil {
		t.Fatal(err)
	}

	if _, err := p.Up(ctx); err != nil {
		t.Fatal(err)
	}
	u, err := NewUserRepo(pool).Get(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if u.Name != "old" || u.Enabled || u.AWG == nil || u.AWG.Address.String() != "10.8.0.2/32" || u.VLESS != nil {
		t.Fatalf("migrated user: %+v", u)
	}

	// Down возвращает имя и флаг в peers.
	if _, err := p.DownTo(ctx, 1); err != nil {
		t.Fatal(err)
	}
	var (
		name    string
		enabled bool
	)
	if err := pool.QueryRow(ctx, `SELECT name, enabled FROM peers WHERE id = $1`, id).Scan(&name, &enabled); err != nil {
		t.Fatal(err)
	}
	if name != "old" || enabled {
		t.Fatalf("after down: %q %v", name, enabled)
	}
}

func TestUserRepoAndIdentities(t *testing.T) {
	pool := testDB(t)
	ctx := context.Background()
	if _, err := provider(t, pool).Up(ctx); err != nil {
		t.Fatal(err)
	}
	repo := NewUserRepo(pool)

	priv, _ := awg.GeneratePrivateKey()
	psk, _ := awg.GeneratePresharedKey()
	both := user.User{
		ID: uuid.New(), Name: "both", Enabled: true,
		AWG: &user.AWGPeer{
			ID: uuid.New(), PrivateKey: priv, PublicKey: priv.PublicKey(), PresharedKey: psk,
			Address: netip.MustParsePrefix("10.8.0.2/32"),
		},
		VLESS: &user.VLESSClient{UUID: uuid.New()},
	}
	if err := repo.Create(ctx, both); err != nil {
		t.Fatal(err)
	}
	vlessOnly := user.User{ID: uuid.New(), Name: "vless", Enabled: true, VLESS: &user.VLESSClient{UUID: uuid.New()}}
	if err := repo.Create(ctx, vlessOnly); err != nil {
		t.Fatal(err)
	}

	got, err := repo.Get(ctx, both.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.AWG == nil || got.AWG.PrivateKey != priv || got.AWG.PresharedKey != psk || got.VLESS.UUID != both.VLESS.UUID || got.CreatedAt.IsZero() {
		t.Fatalf("get: %+v", got)
	}

	// Тот же адрес — ErrAddressTaken, и транзакция откатывается целиком.
	dup := both
	dup.ID, dup.AWG = uuid.New(), &user.AWGPeer{ID: uuid.New(), PrivateKey: psk, PublicKey: psk.PublicKey(), PresharedKey: psk, Address: both.AWG.Address}
	dup.VLESS = &user.VLESSClient{UUID: uuid.New()}
	if err := repo.Create(ctx, dup); !errors.Is(err, user.ErrAddressTaken) {
		t.Fatalf("dup address: %v", err)
	}
	if _, err := repo.Get(ctx, dup.ID); !errors.Is(err, user.ErrNotFound) {
		t.Fatalf("пользователь не должен остаться после отката: %v", err)
	}

	list, err := repo.List(ctx)
	if err != nil || len(list) != 2 {
		t.Fatalf("list: %v %d", err, len(list))
	}
	used, err := repo.UsedAddresses(ctx)
	if err != nil || len(used) != 1 {
		t.Fatalf("used: %v %v", err, used)
	}

	// last_seen_at: сначала NULL, двигается только вперёд, неизвестные id не мешают.
	if got.LastSeen != nil {
		t.Fatalf("last seen before activity: %v", got.LastSeen)
	}
	seen := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	if err := repo.TouchLastSeen(ctx, map[uuid.UUID]time.Time{both.ID: seen, uuid.New(): seen}); err != nil {
		t.Fatal(err)
	}
	if err := repo.TouchLastSeen(ctx, map[uuid.UUID]time.Time{both.ID: seen.Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if got, _ := repo.Get(ctx, both.ID); got.LastSeen == nil || !got.LastSeen.Equal(seen) {
		t.Fatalf("last seen = %v, want %v", got.LastSeen, seen)
	}
	if got, _ := repo.Get(ctx, vlessOnly.ID); got.LastSeen != nil {
		t.Fatalf("last seen of untouched user = %v", got.LastSeen)
	}

	if err := repo.SetEnabled(ctx, both.ID, false); err != nil {
		t.Fatal(err)
	}
	if err := repo.Delete(ctx, both.ID); err != nil {
		t.Fatal(err)
	}
	var n int
	_ = pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM peers) + (SELECT count(*) FROM vless_clients WHERE user_id = $1)`, both.ID).Scan(&n)
	if n != 0 {
		t.Fatalf("каскадное удаление: осталось %d строк", n)
	}
	if err := repo.Delete(ctx, both.ID); !errors.Is(err, user.ErrNotFound) {
		t.Fatalf("second delete: %v", err)
	}

	// Личность Xray создаётся один раз и дальше не меняется.
	xr := NewXrayIdentityRepo(pool)
	first, err := xr.GetOrCreate(ctx, xray.GenerateIdentity)
	if err != nil {
		t.Fatal(err)
	}
	second, err := xr.GetOrCreate(ctx, xray.GenerateIdentity)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatal("личность Xray изменилась при повторном запуске")
	}
}
