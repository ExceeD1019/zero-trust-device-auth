-- 既存のDB1に「端末の証明」の表を足す（新しく作るDBは init.sql に含まれているので不要）
--   docker compose exec -T db1 psql -U app -d business < db/db1/migrations/001-request-proofs.sql
CREATE TABLE IF NOT EXISTS request_proofs (
    jti        TEXT PRIMARY KEY,
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS request_proofs_expires ON request_proofs (expires_at);
GRANT SELECT, INSERT, DELETE ON request_proofs TO api;
