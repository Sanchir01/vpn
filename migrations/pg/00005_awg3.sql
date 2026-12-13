-- +goose Up
-- AmneziaWG 3: ключ шифрования заголовков (base64, как в awg-quick). NULL означает личность
-- AWG 1.x/2.x: IdentityRepo.GetOrCreate при старте один раз генерирует для неё новую маскировку,
-- ключ сервера остаётся прежним.
ALTER TABLE server_identity ADD COLUMN header_protection_key TEXT;

-- Колонки из 00004_awg2: в ветке post-quantum номер 4 занят 00004_xray_vless_enc, и на базах
-- оттуда goose считает 00004_awg2 применённой и пропускает её.
ALTER TABLE server_identity
    ADD COLUMN IF NOT EXISTS s3     INT,
    ADD COLUMN IF NOT EXISTS s4     INT,
    ADD COLUMN IF NOT EXISTS h1_max BIGINT,
    ADD COLUMN IF NOT EXISTS h2_max BIGINT,
    ADD COLUMN IF NOT EXISTS h3_max BIGINT,
    ADD COLUMN IF NOT EXISTS h4_max BIGINT;

-- +goose Down
ALTER TABLE server_identity DROP COLUMN header_protection_key;
