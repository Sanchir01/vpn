-- +goose Up
-- AmneziaWG 2.0: паддинги cookie reply (s3) и пакетов данных (s4), заголовки h1..h4 становятся
-- диапазонами [hN, hN_max]. NULL в s3 означает личность AWG 1.x: IdentityRepo.GetOrCreate при
-- старте один раз генерирует для неё новую маскировку, ключ сервера остаётся прежним.
ALTER TABLE server_identity
    ADD COLUMN s3     INT,
    ADD COLUMN s4     INT,
    ADD COLUMN h1_max BIGINT,
    ADD COLUMN h2_max BIGINT,
    ADD COLUMN h3_max BIGINT,
    ADD COLUMN h4_max BIGINT;

-- +goose Down
-- Остаются нижние границы диапазонов: личность снова валидна для 1.x, но конфиги 2.0 перестанут работать.
ALTER TABLE server_identity
    DROP COLUMN s3,
    DROP COLUMN s4,
    DROP COLUMN h1_max,
    DROP COLUMN h2_max,
    DROP COLUMN h3_max,
    DROP COLUMN h4_max;
