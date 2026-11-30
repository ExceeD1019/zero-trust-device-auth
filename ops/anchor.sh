#!/bin/bash
# 監査ログの改ざんチェック（定期実行。手動なら scripts/audit-verify.sh）
#   1. ハッシュチェーンの検査（途中の行の書き換え・削除・差し替えを検出）
#   2. 保管庫にある「過去の末尾の行のハッシュ（控え）」と照合（末尾をまとめて消す・全体を作り直す、を検出）
#   3. 問題がなければ、今の末尾を保管庫に追記する
# 控えは保管庫（追記のみ・削除不可）にあるので、DB の管理者権限を奪われても書き換えられない
. /ops/common.sh
ng=0

broken=$(db1 -c "SELECT id || ' ' || problem FROM audit_verify()")
if [ -n "$broken" ]; then
  log "NG chain: 改ざんの疑いがある行"; echo "$broken" | sed 's/^/    id=/'; ng=1
else
  log "OK chain ($(db1 -c 'SELECT count(*) FROM audit_logs') rows)"
fi

anchors=$(vault "$VAULT/anchors")
if [ -n "$anchors" ]; then
  # 控えを一時テーブルに入れて、DB の今の値と1回のクエリで突き合わせる
  mismatch=$( { echo "CREATE TEMP TABLE a (at text, id bigint, hash text);"
                echo "COPY a FROM STDIN WITH (DELIMITER ' ');"
                echo "$anchors"; echo '\.'
                echo "SELECT a.id || ' ' || coalesce(l.hash, '(row missing)') FROM a
                      LEFT JOIN audit_logs l ON l.id = a.id WHERE l.hash IS DISTINCT FROM a.hash;"
              } | db1 -q )
  if [ -n "$mismatch" ]; then
    log "NG anchors: 控えと一致しない"; echo "$mismatch" | sed 's/^/    id=/'; ng=1
  else
    log "OK anchors ($(echo "$anchors" | wc -l) entries)"
  fi
fi

if [ "$ng" = 0 ]; then
  head=$(db1 -c "SELECT id || ' ' || hash FROM audit_logs ORDER BY id DESC LIMIT 1")
  last=$(echo "$anchors" | tail -n1 | cut -d' ' -f2-)
  if [ -n "$head" ] && [ "$head" != "$last" ]; then
    echo "$head" | vault -X POST --data-binary @- "$VAULT/anchors" >/dev/null && log "anchored id=${head%% *}"
  fi
else
  log "NG があるので控えは追記しません"
fi
exit $ng
