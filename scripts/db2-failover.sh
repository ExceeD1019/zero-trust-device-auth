#!/bin/bash
# DB2の手動フェイルオーバー：複製をプライマリに昇格させる
#   scripts/db2-failover.sh
# 手順
#   1. 今の複製（standby）を探す
#   2. もう一方（旧プライマリ）を止める（フェンシング。中途半端に生きていて書き込みを受けるのを防ぐ）
#   3. 複製を昇格させる
# APIの接続先は「書き込めるノード」を自動で選ぶので、設定変更や再起動はいらない
set -euo pipefail
cd "$(dirname "$0")/.."

running() { docker compose ps --status running --services 2>/dev/null | grep -qx "$1"; }
in_recovery() { docker compose exec -T "$1" psql -U owner -d confidential -tAc 'SELECT pg_is_in_recovery()' 2>/dev/null; }

standby=""
for node in db2 db2b; do
  if running "$node" && [ "$(in_recovery "$node")" = "t" ]; then standby=$node; fi
done
[ -n "$standby" ] || { echo "昇格できる複製が見つかりません（scripts/db2-status.sh で確認）" >&2; exit 1; }
old=$([ "$standby" = db2 ] && echo db2b || echo db2)

echo "1/3 旧プライマリ $old を停止（フェンシング）"
docker compose stop "$old" >/dev/null 2>&1 || true

echo "2/3 $standby をプライマリに昇格"
docker compose exec -T "$standby" psql -U owner -d confidential -tAc 'SELECT pg_promote(wait => true)' >/dev/null

echo "3/3 確認"
scripts/db2-status.sh
echo
echo "$old は止めたままにしてください。戻すときは複製として作り直します: scripts/db2-rejoin.sh $old"
