-- +goose Up
-- Постквантовый гибридный обмен ключами (X25519 + ML-KEM-768).
--
-- Долговременный ключ сервера, как и server_identity, создаётся при первом запуске
-- и не должен меняться: клиенты сверяют его отпечаток. Хранятся только секретные части:
-- приватный X25519 (32 байта) и seed ML-KEM-768 (64 байта), оба в base64.
-- Публичные ключи вычисляются из них.
CREATE TABLE server_pq_identity (
    id          SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    x25519_priv TEXT        NOT NULL,
    mlkem_seed  TEXT        NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Если preshared_key пира получен из PQ-обмена, pq_cipher содержит AEAD обмена
-- (chacha20-poly1305 / aes-256-gcm), а pq_at — время обмена. NULL — PSK выдан сервером случайно.
ALTER TABLE peers
    ADD COLUMN pq_cipher TEXT,
    ADD COLUMN pq_at     TIMESTAMPTZ;

-- +goose Down
ALTER TABLE peers
    DROP COLUMN pq_at,
    DROP COLUMN pq_cipher;
DROP TABLE server_pq_identity;
