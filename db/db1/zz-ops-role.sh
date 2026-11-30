#!/bin/bash
# 運用（監査ログの照合・バックアップ）用の DB ユーザー（ops）。すべて読めるが、何も書けない。
# init.sql などの後に実行される。既存の DB には一度だけ手で流す（README 参照）
set -euo pipefail
psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v pw="$OPS_DB_PASSWORD" <<'SQL'
CREATE ROLE ops LOGIN PASSWORD :'pw';
GRANT pg_read_all_data TO ops;
SQL
