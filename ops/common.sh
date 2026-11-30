# 運用スクリプト共通の設定
set -euo pipefail
export PGUSER=ops PGPASSWORD="$OPS_DB_PASSWORD" PGCONNECT_TIMEOUT=5
VAULT=${VAULT_URL:-http://vault:8200}
vault() { curl -fsS -H "Authorization: Bearer $VAULT_TOKEN" "$@"; }
db1() { psql -h db1 -d business -v ON_ERROR_STOP=1 -tA "$@"; }
# DB2 は2台。読むだけなので複製（standby）を優先し、プライマリに負荷をかけない
DB2_HOSTS=db2,db2b
DB2_ATTRS=prefer-standby
log() { echo "$(date -u +%H:%M:%S) $*"; }
