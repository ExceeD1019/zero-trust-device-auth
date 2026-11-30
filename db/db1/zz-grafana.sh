#!/bin/bash
# Grafana 用の読み取り専用ユーザー。見られるのは監査ログ（audit_logs）だけ。
# init.sql の後に実行されるように、ファイル名を zz- で始めている。
set -euo pipefail
psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
  -v pw="$GRAFANA_DB_PASSWORD" <<'SQL'
CREATE ROLE grafana_reader LOGIN PASSWORD :'pw';
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM grafana_reader;
GRANT CONNECT ON DATABASE business TO grafana_reader;
GRANT USAGE ON SCHEMA public TO grafana_reader;
GRANT SELECT ON audit_logs TO grafana_reader;
SQL
