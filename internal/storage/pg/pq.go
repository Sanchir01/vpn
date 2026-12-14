package pg

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Sanchir01/vpn/internal/pq"
)

type PQIdentityRepo struct{ db *pgxpool.Pool }

func NewPQIdentityRepo(db *pgxpool.Pool) *PQIdentityRepo { return &PQIdentityRepo{db: db} }

// GetOrCreate возвращает сохранённый постквантовый ключ сервера, а при первом запуске
// создаёт и сохраняет новый. Безопасно при одновременном старте нескольких процессов:
// побеждает первая вставка, остальные читают её результат.
func (r *PQIdentityRepo) GetOrCreate(ctx context.Context) (*pq.ServerKey, error) {
	gen, err := pq.GenerateServerKey()
	if err != nil {
		return nil, err
	}
	x, seed := gen.Bytes()
	_, err = r.db.Exec(ctx, `
		INSERT INTO server_pq_identity (id, x25519_priv, mlkem_seed) VALUES (1, $1, $2)
		ON CONFLICT (id) DO NOTHING`,
		base64.StdEncoding.EncodeToString(x), base64.StdEncoding.EncodeToString(seed))
	if err != nil {
		return nil, fmt.Errorf("pg: insert pq identity: %w", err)
	}

	var xs, ss string
	err = r.db.QueryRow(ctx, `SELECT x25519_priv, mlkem_seed FROM server_pq_identity WHERE id = 1`).Scan(&xs, &ss)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errors.New("pg: pq identity disappeared")
	}
	if err != nil {
		return nil, fmt.Errorf("pg: select pq identity: %w", err)
	}
	xb, err := base64.StdEncoding.DecodeString(xs)
	if err != nil {
		return nil, fmt.Errorf("pg: pq identity x25519: %w", err)
	}
	sb, err := base64.StdEncoding.DecodeString(ss)
	if err != nil {
		return nil, fmt.Errorf("pg: pq identity ml-kem seed: %w", err)
	}
	return pq.ServerKeyFromBytes(xb, sb)
}
