package pg

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Sanchir01/vpn/internal/awg"
	"github.com/Sanchir01/vpn/internal/xray"
)

type IdentityRepo struct{ db *pgxpool.Pool }

func NewIdentityRepo(db *pgxpool.Pool) *IdentityRepo { return &IdentityRepo{db: db} }

// GetOrCreate возвращает сохранённую личность сервера, а при первом запуске
// сохраняет сгенерированную gen. Безопасно при одновременном старте нескольких процессов.
// Личность AWG 1.x/2.x (header_protection_key IS NULL, создана до миграции 00005) один раз
// переводится на AWG 3: ключ остаётся, маскировка берётся из gen, и все выданные AWG-конфиги
// надо скачать заново.
func (r *IdentityRepo) GetOrCreate(ctx context.Context, gen func() (awg.Identity, error)) (awg.Identity, error) {
	id, err := gen()
	if err != nil {
		return awg.Identity{}, err
	}
	o := id.Obfuscation
	_, err = r.db.Exec(ctx, `
		INSERT INTO server_identity (id, private_key, jc, jmin, jmax, s1, s2, s3, s4,
			h1, h1_max, h2, h2_max, h3, h3_max, h4, h4_max, header_protection_key)
		VALUES (1, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
		ON CONFLICT (id) DO UPDATE SET
			jc = EXCLUDED.jc, jmin = EXCLUDED.jmin, jmax = EXCLUDED.jmax,
			s1 = EXCLUDED.s1, s2 = EXCLUDED.s2, s3 = EXCLUDED.s3, s4 = EXCLUDED.s4,
			h1 = EXCLUDED.h1, h1_max = EXCLUDED.h1_max, h2 = EXCLUDED.h2, h2_max = EXCLUDED.h2_max,
			h3 = EXCLUDED.h3, h3_max = EXCLUDED.h3_max, h4 = EXCLUDED.h4, h4_max = EXCLUDED.h4_max,
			header_protection_key = EXCLUDED.header_protection_key
		WHERE server_identity.header_protection_key IS NULL`,
		id.PrivateKey.String(), o.Jc, o.Jmin, o.Jmax, o.S1, o.S2, o.S3, o.S4,
		int64(o.H1.Min), int64(o.H1.Max), int64(o.H2.Min), int64(o.H2.Max),
		int64(o.H3.Min), int64(o.H3.Max), int64(o.H4.Min), int64(o.H4.Max), o.HeaderProtectionKey.String())
	if err != nil {
		return awg.Identity{}, fmt.Errorf("pg: upsert identity: %w", err)
	}

	var (
		pk, hpk string
		h       [8]int64
		res     awg.Identity
	)
	ro := &res.Obfuscation
	err = r.db.QueryRow(ctx, `
		SELECT private_key, jc, jmin, jmax, s1, s2, s3, s4,
			h1, h1_max, h2, h2_max, h3, h3_max, h4, h4_max, header_protection_key
		FROM server_identity WHERE id = 1`).
		Scan(&pk, &ro.Jc, &ro.Jmin, &ro.Jmax, &ro.S1, &ro.S2, &ro.S3, &ro.S4,
			&h[0], &h[1], &h[2], &h[3], &h[4], &h[5], &h[6], &h[7], &hpk)
	if err != nil {
		return awg.Identity{}, fmt.Errorf("pg: select identity: %w", err)
	}
	ro.H1 = awg.HeaderRange{Min: uint32(h[0]), Max: uint32(h[1])}
	ro.H2 = awg.HeaderRange{Min: uint32(h[2]), Max: uint32(h[3])}
	ro.H3 = awg.HeaderRange{Min: uint32(h[4]), Max: uint32(h[5])}
	ro.H4 = awg.HeaderRange{Min: uint32(h[6]), Max: uint32(h[7])}
	if res.PrivateKey, err = awg.ParseKey(pk); err != nil {
		return awg.Identity{}, err
	}
	if ro.HeaderProtectionKey, err = awg.ParseKey(hpk); err != nil {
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
	_, err = r.db.Exec(ctx, `
		INSERT INTO xray_identity (id, private_key, short_id)
		VALUES (1, $1, $2)
		ON CONFLICT (id) DO NOTHING`,
		id.PrivateKeyString(), id.ShortID)
	if err != nil {
		return xray.Identity{}, fmt.Errorf("pg: insert xray identity: %w", err)
	}

	var (
		pk  string
		res xray.Identity
	)
	err = r.db.QueryRow(ctx, `SELECT private_key, short_id FROM xray_identity WHERE id = 1`).
		Scan(&pk, &res.ShortID)
	if err != nil {
		return xray.Identity{}, fmt.Errorf("pg: select xray identity: %w", err)
	}
	if res.PrivateKey, err = xray.ParsePrivateKey(pk); err != nil {
		return xray.Identity{}, err
	}
	return res, res.Validate()
}
