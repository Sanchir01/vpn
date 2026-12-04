-- +goose Up
-- Общая сущность «пользователь»: к нему привязаны AWG-пир и/или VLESS-клиент.
CREATE TABLE IF NOT EXISTS  users (
    id         UUID PRIMARY KEY,
    name       TEXT        NOT NULL,
    enabled    BOOLEAN     NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Существующие пиры становятся пользователями с тем же id.
INSERT INTO users (id, name, enabled, created_at)
SELECT id, name, enabled, created_at FROM peers;

ALTER TABLE peers ADD COLUMN user_id UUID REFERENCES users (id) ON DELETE CASCADE;
UPDATE peers SET user_id = id;
ALTER TABLE peers ALTER COLUMN user_id SET NOT NULL;
ALTER TABLE peers ADD CONSTRAINT peers_user_id_key UNIQUE (user_id);
-- Имя и включённость теперь живут в users.
ALTER TABLE peers DROP COLUMN name, DROP COLUMN enabled;

-- Ключ REALITY и shortId сервера Xray. Генерируются при первом запуске и должны
-- оставаться неизменными: иначе все выданные vless://-ссылки перестанут работать.
CREATE TABLE xray_identity (
    id          SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    private_key TEXT        NOT NULL,
    short_id    TEXT        NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE vless_clients (
    user_id    UUID PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    uuid       UUID        NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE vless_clients;
DROP TABLE xray_identity;

ALTER TABLE peers ADD COLUMN name TEXT, ADD COLUMN enabled BOOLEAN NOT NULL DEFAULT TRUE;
UPDATE peers p SET name = u.name, enabled = u.enabled FROM users u WHERE u.id = p.user_id;
ALTER TABLE peers ALTER COLUMN name SET NOT NULL;
ALTER TABLE peers DROP COLUMN user_id;
DROP TABLE users;
