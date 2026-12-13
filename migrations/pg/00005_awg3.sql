-- +goose Up
-- AmneziaWG 3: ключ шифрования заголовков (base64, как в awg-quick). NULL означает личность
-- AWG 1.x/2.x: IdentityRepo.GetOrCreate при старте один раз генерирует для неё новую маскировку,
-- ключ сервера остаётся прежним.
ALTER TABLE server_identity ADD COLUMN header_protection_key TEXT;

-- +goose Down
ALTER TABLE server_identity DROP COLUMN header_protection_key;
