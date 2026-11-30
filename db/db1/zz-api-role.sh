#!/bin/bash
# APIが使うDBユーザー（api）。DBの管理者（スーパーユーザー）ではなく、必要な権限だけを持たせる。
# 監査ログは「読む・追記する」だけ。APIが乗っ取られても、監査ログを書き換えたり消したりできない。
# init.sql / audit-chain.sql の後に実行される。既存のDBには一度だけ手で流す（README参照）。
set -euo pipefail

psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v pw="$DB1_API_PASSWORD" <<'SQL'
CREATE ROLE api LOGIN PASSWORD :'pw';
GRANT CONNECT ON DATABASE business TO api;
GRANT USAGE ON SCHEMA public TO api;
GRANT SELECT, INSERT, UPDATE, DELETE
    ON users, user_roles, devices, challenges, sessions, notes, edit_requests TO api;
GRANT SELECT, INSERT, DELETE ON request_proofs TO api;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO api;
GRANT SELECT, INSERT ON audit_logs TO api;
SQL
