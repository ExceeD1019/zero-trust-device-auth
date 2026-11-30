#!/bin/bash
# フェイルオーバーで外したノードを、新しいプライマリの複製として作り直す
#   scripts/db2-rejoin.sh <db2|db2b> --yes
# 注意: そのノードのデータ（Dockerボリューム）を削除して、プライマリから丸ごとコピーし直す
set -euo pipefail
cd "$(dirname "$0")/.."

node=${1:-}
case "$node" in db2|db2b) ;; *) echo "使い方: scripts/db2-rejoin.sh <db2|db2b> --yes" >&2; exit 1 ;; esac
peer=$([ "$node" = db2 ] && echo db2b || echo db2)

# 相手がプライマリとして動いていることを確認してから消す（両方のデータを失わないように）
if [ "$(docker compose exec -T "$peer" psql -U owner -d confidential -tAc 'SELECT NOT pg_is_in_recovery()' 2>/dev/null)" != "t" ]; then
  echo "$peer がプライマリとして動いていません。中止します" >&2; exit 1
fi
[ "${2:-}" = "--yes" ] || { echo "$node のデータを削除して $peer から作り直します。よければ --yes を付けて実行してください" >&2; exit 1; }

project=$(docker compose config --format json | python -c 'import json,sys; print(json.load(sys.stdin)["name"])' 2>/dev/null || echo device-auth)
echo "1/3 $node を停止してデータを削除"
docker compose rm -sf "$node" >/dev/null 2>&1
docker volume rm "${project}_${node}-data" >/dev/null

echo "2/3 $node を起動（$peer からコピーして複製になる）"
docker compose up -d --wait "$node" >/dev/null 2>&1

echo "3/3 確認"
scripts/db2-status.sh
