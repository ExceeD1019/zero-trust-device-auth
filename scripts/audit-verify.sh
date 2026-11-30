#!/bin/bash
# 監査ログの改ざんチェック
#   1. ハッシュチェーンの検査（途中の行の書き換え・削除・差し替えを検出）
#   2. 前回までに控えた「末尾の行のハッシュ」と照合（末尾の行をまとめて消された場合を検出）
#   3. 今の末尾を控えに追記する
#
# 控え（audit-anchors.log）はDBの外に置く。DBの管理者権限を奪われても、ここまでは書き換えられない前提。
# 本番では、別のサーバーや書き換えできないストレージ（WORM）、SIEM などに送る。
set -uo pipefail
cd "$(dirname "$0")/.."
ANCHORS=${AUDIT_ANCHORS:-audit-anchors.log}

sql() { docker compose exec -T db1 psql -U app -d business -tAF ' ' -c "$1" < /dev/null; }   # ループの入力を横取りしないように
ng=0

echo "1/3 ハッシュチェーンの検査"
broken=$(sql "SELECT id, problem FROM audit_verify()")
if [ -n "$broken" ]; then
  echo "  NG: 改ざんの疑いがある行"; echo "$broken" | sed 's/^/    id=/'; ng=1
else
  echo "  OK（$(sql 'SELECT count(*) FROM audit_logs') 行）"
fi

echo "2/3 控えとの照合（$ANCHORS）"
if [ -f "$ANCHORS" ]; then
  checked=0; anchor_ng=0
  while read -r _when id hash; do
    [ -n "${id:-}" ] || continue
    now=$(sql "SELECT hash FROM audit_logs WHERE id = $id")
    if [ "$now" != "$hash" ]; then
      echo "  NG: id=$id が控えと一致しない（${now:-行が存在しない}）"; ng=1; anchor_ng=1
    fi
    checked=$((checked + 1))
  done < "$ANCHORS"
  [ "$anchor_ng" = 0 ] && echo "  OK（控え $checked 件）"
else
  echo "  控えはまだありません"
fi

echo "3/3 今の末尾を控える"
if [ "$ng" = 0 ]; then
  head=$(sql "SELECT id, hash FROM audit_logs ORDER BY id DESC LIMIT 1")
  [ -n "$head" ] && echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $head" >> "$ANCHORS" && echo "  id=${head%% *} を控えました"
else
  echo "  NG があるので控えません"
fi
exit $ng
