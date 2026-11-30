#!/bin/bash
# DB2のレプリケーション用ユーザー。init.sh の後に実行されるように zz- で始めている。
# 複製を作るための接続（replication）だけを、バックエンドネットワークから許可する。
set -euo pipefail

psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v pw="$DB2_REPLICATION_PASSWORD" <<'SQL'
CREATE ROLE replicator WITH REPLICATION LOGIN PASSWORD :'pw';
SQL

cat >> "$PGDATA/pg_hba.conf" <<'EOF'
# レプリケーション（db2 <-> db2b）
host replication replicator 172.30.0.0/24 scram-sha-256
EOF
