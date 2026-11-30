#!/bin/bash
# DB2ノード（db2 / db2b 共通）の起動スクリプト。
# どちらのノードもプライマリにも複製（スタンバイ）にもなれる。起動時に相手の状態を見て役割を決める。
#
#   データが空    … 相手がプライマリなら、相手から丸ごとコピー（pg_basebackup）して複製として起動
#                    DB2_BOOTSTRAP_PRIMARY=true で相手がプライマリでなければ、新しいプライマリとして初期化
#   データあり    … 自分がプライマリだったのに、相手がすでにプライマリ（＝フェイルオーバー済み）なら起動しない
#                    二重プライマリ（スプリットブレイン）で、別々の書き込みが起きるのを防ぐ
set -euo pipefail

PGDATA=${PGDATA:-/var/lib/postgresql/data}
NODE=${DB2_NODE:?DB2_NODE is required}
PEER=${DB2_PEER:?DB2_PEER is required}

peer_is_primary() {
  [ "$(PGPASSWORD="$DB2_REPLICATION_PASSWORD" PGCONNECT_TIMEOUT=2 \
       psql -h "$PEER" -U replicator -d postgres -tAc 'SELECT NOT pg_is_in_recovery()' 2>/dev/null)" = "t" ]
}

if [ ! -s "$PGDATA/PG_VERSION" ]; then
  if [ "${DB2_BOOTSTRAP_PRIMARY:-false}" = "true" ] && ! peer_is_primary; then
    echo "[$NODE] 初回起動: プライマリとして初期化します"
  else
    echo "[$NODE] $PEER がプライマリになるのを待って、複製を作ります"
    until peer_is_primary; do sleep 2; done
    mkdir -p "$PGDATA" && chown postgres:postgres "$PGDATA" && chmod 700 "$PGDATA"
    # -R: 複製として動くための設定（standby.signal と接続先）を書き込む
    gosu postgres env PGPASSWORD="$DB2_REPLICATION_PASSWORD" \
      pg_basebackup -h "$PEER" -U replicator -D "$PGDATA" -R -X stream --checkpoint=fast
    echo "[$NODE] 複製の作成が完了しました"
  fi
elif [ ! -f "$PGDATA/standby.signal" ] && peer_is_primary; then
  echo "[$NODE] 起動を中止: $PEER がすでにプライマリです（フェイルオーバー済み）。" >&2
  echo "[$NODE] このまま起動すると二重プライマリになるため、複製として作り直してください: scripts/db2-rejoin.sh $NODE" >&2
  exit 1
fi

# wal_keep_size: 複製が一時的に遅れても追いつけるよう、変更履歴（WAL）を多めに残す
exec docker-entrypoint.sh postgres -c wal_keep_size=256MB
