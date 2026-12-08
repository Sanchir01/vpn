package pg

import (
	"context"
	"encoding/base64"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Sanchir01/vpn/internal/awg"
	"github.com/Sanchir01/vpn/internal/xray"
)

type IdentityRepo struct{ db *pgxpool.Pool }

func NewIdentityRepo(db *pgxpool.Pool) *IdentityRepo { return &IdentityRepo{db: db} }

// GetOrCreate возвращает сохранённую личность сервера, а при первом запуске
// сохраняет сгенерированную gen. Безопасно при одновременном старте нескольких процессов.
func (r *IdentityRepo) GetOrCreate(ctx context.Context, gen func() (awg.Identity, error)) (awg.Identity, error) {
	id, err := gen()
	if err != nil {
		return awg.Identity{}, err
	}
	o := id.Obfuscation
	_, err = r.db.Exec(ctx, `
		INSERT INTO server_identity (id, private_key, jc, jmin, jmax, s1, s2, h1, h2, h3, h4)
		VALUES (1, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		ON CONFLICT (id) DO NOTHING`,
		id.PrivateKey.String(), o.Jc, o.Jmin, o.Jmax, o.S1, o.S2,
		int64(o.H1), int64(o.H2), int64(o.H3), int64(o.H4))
	if err != nil {
		return awg.Identity{}, fmt.Errorf("pg: insert identity: %w", err)
	}

	var (
		pk             string
		h1, h2, h3, h4 int64
		res            awg.Identity
	)
	ro := &res.Obfuscation
	err = r.db.QueryRow(ctx, `
		SELECT private_key, jc, jmin, jmax, s1, s2, h1, h2, h3, h4
		FROM server_identity WHERE id = 1`).
		Scan(&pk, &ro.Jc, &ro.Jmin, &ro.Jmax, &ro.S1, &ro.S2, &h1, &h2, &h3, &h4)
	if err != nil {
		return awg.Identity{}, fmt.Errorf("pg: select identity: %w", err)
	}
	ro.H1, ro.H2, ro.H3, ro.H4 = uint32(h1), uint32(h2), uint32(h3), uint32(h4)
	if res.PrivateKey, err = awg.ParseKey(pk); err != nil {
		return awg.Identity{}, err
	}
	return res, nil
}

type XrayIdentityRepo struct{ db *pgxpool.Pool }

func NewXrayIdentityRepo(db *pgxpool.Pool) *XrayIdentityRepo { return &XrayIdentityRepo{db: db} }

// GetOrCreate возвращает сохранённые ключ REALITY и shortId, а при первом запуске
// сохраняет сгенерированные gen. Как и личность AWG, менять их нельзя.
func (r *XrayIdentityRepo) GetOrCreate(ctx context.Context, gen func() (xray.Identity, error)) (xray.Identity, error) {
	id, err := gen()
	if err != nil {
		return xray.Identity{}, err
	}
	seed := base64.RawURLEncoding.EncodeToString(id.MLKEMSeed[:])
	_, err = r.db.Exec(ctx, `
		INSERT INTO xray_identity (id, private_key, short_id, mlkem_seed)
		VALUES (1, $1, $2, $3)
		ON CONFLICT (id) DO NOTHING`,
		id.PrivateKeyString(), id.ShortID, seed)
	if err != nil {
		return xray.Identity{}, fmt.Errorf("pg: insert xray identity: %w", err)
	}
	// Сервер, созданный до PQ: seed дописывается один раз, существующий не перезаписывается.
	_, err = r.db.Exec(ctx, `UPDATE xray_identity SET mlkem_seed = $1 WHERE id = 1 AND mlkem_seed IS NULL`, seed)
	if err != nil {
		return xray.Identity{}, fmt.Errorf("pg: set xray mlkem seed: %w", err)
	}

	var (
		pk, ms string
		res    xray.Identity
	)
	err = r.db.QueryRow(ctx, `SELECT private_key, short_id, mlkem_seed FROM xray_identity WHERE id = 1`).
		Scan(&pk, &res.ShortID, &ms)
	if err != nil {
		return xray.Identity{}, fmt.Errorf("pg: select xray identity: %w", err)
	}
	if res.PrivateKey, err = xray.ParsePrivateKey(pk); err != nil {
		return xray.Identity{}, err
	}
	if res.MLKEMSeed, err = xray.ParseMLKEMSeed(ms); err != nil {
		return xray.Identity{}, err
	}
	return res, res.Validate()
}
