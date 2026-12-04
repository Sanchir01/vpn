-- +goose Up
-- Когда пользователь последний раз пользовался VPN (любым протоколом); NULL — ещё ни разу.
-- Пишет user.Service.TrackActivity по handshake AWG и росту трафика VLESS.
ALTER TABLE users ADD COLUMN last_seen_at TIMESTAMPTZ;

-- +goose Down
ALTER TABLE users DROP COLUMN last_seen_at;
