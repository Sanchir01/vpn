-- +goose Up
-- Seed ML-KEM-768 для постквантового VLESS Encryption. NULL у серверов, созданных раньше:
-- GetOrCreate дописывает его один раз. Менять нельзя: от него зависят выданные PQ-ссылки.
ALTER TABLE xray_identity ADD COLUMN mlkem_seed TEXT;

-- +goose Down
ALTER TABLE xray_identity DROP COLUMN mlkem_seed;
