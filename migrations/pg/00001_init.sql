-- +goose Up
-- Ключ и параметры маскировки сервера. Генерируются при первом запуске
-- и должны оставаться неизменными: иначе все выданные конфиги перестанут работать.
CREATE TABLE server_identity (
    id          SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    private_key TEXT        NOT NULL,
    jc          INT         NOT NULL,
    jmin        INT         NOT NULL,
    jmax        INT         NOT NULL,
    s1          INT         NOT NULL,
    s2          INT         NOT NULL,
    h1          BIGINT      NOT NULL,
    h2          BIGINT      NOT NULL,
    h3          BIGINT      NOT NULL,
    h4          BIGINT      NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE peers (
    id            UUID PRIMARY KEY,
    name          TEXT        NOT NULL,
    public_key    TEXT        NOT NULL UNIQUE,
    -- Приватный ключ клиента хранится, чтобы конфиг можно было скачать повторно.
    private_key   TEXT        NOT NULL,
    preshared_key TEXT        NOT NULL,
    address       TEXT        NOT NULL UNIQUE,
    enabled       BOOLEAN     NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE peers;
DROP TABLE server_identity;
