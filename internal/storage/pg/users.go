package pg

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Sanchir01/vpn/internal/awg"
	"github.com/Sanchir01/vpn/internal/feature/user"
)

type UserRepo struct{ db *pgxpool.Pool }

func NewUserRepo(db *pgxpool.Pool) *UserRepo { return &UserRepo{db: db} }

const userSelect = `
	SELECT u.id, u.name, u.enabled, u.created_at, u.last_seen_at,
	       p.id, p.public_key, p.private_key, p.preshared_key, p.address, p.pq_cipher, p.pq_at,
	       v.uuid
	FROM users u
	LEFT JOIN peers p ON p.user_id = u.id
	LEFT JOIN vless_clients v ON v.user_id = u.id`

// Create сохраняет пользователя вместе с AWG-пиром и VLESS-клиентом в одной транзакции.
func (r *UserRepo) Create(ctx context.Context, u user.User) error {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("pg: create user: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `INSERT INTO users (id, name, enabled) VALUES ($1, $2, $3)`,
		u.ID, u.Name, u.Enabled); err != nil {
		return fmt.Errorf("pg: create user: %w", err)
	}
	if p := u.AWG; p != nil {
		_, err := tx.Exec(ctx, `
			INSERT INTO peers (id, user_id, public_key, private_key, preshared_key, address)
			VALUES ($1, $2, $3, $4, $5, $6)`,
			p.ID, u.ID, p.PublicKey.String(), p.PrivateKey.String(), p.PresharedKey.String(), p.Address.String())
		if err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "peers_address_key" {
				return user.ErrAddressTaken
			}
			return fmt.Errorf("pg: create peer: %w", err)
		}
	}
	if v := u.VLESS; v != nil {
		if _, err := tx.Exec(ctx, `INSERT INTO vless_clients (user_id, uuid) VALUES ($1, $2)`,
			u.ID, v.UUID); err != nil {
			return fmt.Errorf("pg: create vless client: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("pg: create user: %w", err)
	}
	return nil
}

func (r *UserRepo) Get(ctx context.Context, id uuid.UUID) (user.User, error) {
	rows, err := r.db.Query(ctx, userSelect+` WHERE u.id = $1`, id)
	if err != nil {
		return user.User{}, fmt.Errorf("pg: get user: %w", err)
	}
	u, err := pgx.CollectExactlyOneRow(rows, scanUser)
	if errors.Is(err, pgx.ErrNoRows) {
		return user.User{}, user.ErrNotFound
	}
	if err != nil {
		return user.User{}, fmt.Errorf("pg: get user: %w", err)
	}
	return u, nil
}

func (r *UserRepo) List(ctx context.Context) ([]user.User, error) {
	rows, err := r.db.Query(ctx, userSelect+` ORDER BY u.created_at, u.id`)
	if err != nil {
		return nil, fmt.Errorf("pg: list users: %w", err)
	}
	us, err := pgx.CollectRows(rows, scanUser)
	if err != nil {
		return nil, fmt.Errorf("pg: list users: %w", err)
	}
	return us, nil
}

// TouchLastSeen обновляет last_seen_at одним запросом; более старое время не затирает новое.
func (r *UserRepo) TouchLastSeen(ctx context.Context, seen map[uuid.UUID]time.Time) error {
	ids := make([]uuid.UUID, 0, len(seen))
	times := make([]time.Time, 0, len(seen))
	for id, t := range seen {
		ids = append(ids, id)
		times = append(times, t)
	}
	_, err := r.db.Exec(ctx, `
		UPDATE users u SET last_seen_at = v.t
		FROM unnest($1::uuid[], $2::timestamptz[]) AS v(id, t)
		WHERE u.id = v.id AND (u.last_seen_at IS NULL OR u.last_seen_at < v.t)`, ids, times)
	if err != nil {
		return fmt.Errorf("pg: touch last seen: %w", err)
	}
	return nil
}

func (r *UserRepo) UsedAddresses(ctx context.Context) ([]netip.Addr, error) {
	rows, err := r.db.Query(ctx, `SELECT address FROM peers`)
	if err != nil {
		return nil, fmt.Errorf("pg: used addresses: %w", err)
	}
	strs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("pg: used addresses: %w", err)
	}
	res := make([]netip.Addr, 0, len(strs))
	for _, s := range strs {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("pg: bad address %q: %w", s, err)
		}
		res = append(res, p.Addr())
	}
	return res, nil
}

func (r *UserRepo) SetEnabled(ctx context.Context, id uuid.UUID, enabled bool) error {
	tag, err := r.db.Exec(ctx, `UPDATE users SET enabled = $2 WHERE id = $1`, id, enabled)
	if err != nil {
		return fmt.Errorf("pg: set enabled: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return user.ErrNotFound
	}
	return nil
}

// SetPQ заменяет preshared_key пира на ключ из постквантового обмена.
func (r *UserRepo) SetPQ(ctx context.Context, userID uuid.UUID, psk awg.Key, cipher string, at time.Time) error {
	tag, err := r.db.Exec(ctx, `
		UPDATE peers SET preshared_key = $2, pq_cipher = $3, pq_at = $4 WHERE user_id = $1`,
		userID, psk.String(), cipher, at)
	if err != nil {
		return fmt.Errorf("pg: set pq: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return user.ErrNoProtocol
	}
	return nil
}

// Delete удаляет пользователя; пир и VLESS-клиент удаляются каскадом.
func (r *UserRepo) Delete(ctx context.Context, id uuid.UUID) error {
	tag, err := r.db.Exec(ctx, `DELETE FROM users WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("pg: delete user: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return user.ErrNotFound
	}
	return nil
}

func scanUser(row pgx.CollectableRow) (user.User, error) {
	var (
		u                   user.User
		peerID, vlessID     uuid.NullUUID
		pub, priv, psk, adr *string
		pqCipher            *string
		pqAt                *time.Time
	)
	if err := row.Scan(&u.ID, &u.Name, &u.Enabled, &u.CreatedAt, &u.LastSeen,
		&peerID, &pub, &priv, &psk, &adr, &pqCipher, &pqAt, &vlessID); err != nil {
		return u, err
	}
	if peerID.Valid {
		p := user.AWGPeer{ID: peerID.UUID}
		var err error
		if p.PublicKey, err = awg.ParseKey(*pub); err != nil {
			return u, err
		}
		if p.PrivateKey, err = awg.ParseKey(*priv); err != nil {
			return u, err
		}
		if p.PresharedKey, err = awg.ParseKey(*psk); err != nil {
			return u, err
		}
		if p.Address, err = netip.ParsePrefix(*adr); err != nil {
			return u, err
		}
		if pqCipher != nil && pqAt != nil {
			p.PQCipher, p.PQAt = *pqCipher, *pqAt
		}
		u.AWG = &p
	}
	if vlessID.Valid {
		u.VLESS = &user.VLESSClient{UUID: vlessID.UUID}
	}
	return u, nil
}
