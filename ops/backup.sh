#!/bin/bash
# DB1・DB2 のバックアップ（定期実行。手動なら docker compose exec ops backup.sh）
#   pg_dump → age で暗号化 → 保管庫へ
# 暗号化には「公開鍵」だけを使う。このコンテナは復号できない（復号用の秘密鍵は backup-keys/ にあり、
# 本番ではオフラインで保管する）。保管庫やこのコンテナを乗っ取られても、中身は読めない
. /ops/common.sh
: "${BACKUP_RECIPIENT:?BACKUP_RECIPIENT（age の公開鍵）が未設定です。scripts/gen-backup-key.sh を実行してください}"
ts=$(date -u +%Y%m%dT%H%M%SZ)
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT

dump() {   # dump <名前> <pg_dump の接続先の引数...>
  local name=$1; shift
  pg_dump -Fc "$@" | age -r "$BACKUP_RECIPIENT" -o "$tmp/$name.age"
  vault -X PUT -H "Content-Type: application/octet-stream" --data-binary @"$tmp/$name.age" \
    "$VAULT/backups/$name-$ts.dump.age" >/dev/null
  log "backup $name-$ts.dump.age ($(wc -c < "$tmp/$name.age") bytes)"
}
dump db1 -h db1 -d business
dump db2 "host=$DB2_HOSTS dbname=confidential target_session_attrs=$DB2_ATTRS"
