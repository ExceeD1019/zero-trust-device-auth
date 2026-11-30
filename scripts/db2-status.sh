#!/bin/bash
# DB2の2台（db2 / db2b）の状態を表示する
#   役割（プライマリ / 複製）、文書数、複製の遅れ
set -uo pipefail
cd "$(dirname "$0")/.."

sql() { docker compose exec -T "$1" psql -U owner -d confidential -tAc "$2" 2>/dev/null; }

for node in db2 db2b; do
  if ! docker compose ps --status running --services 2>/dev/null | grep -qx "$node"; then
    printf '%-5s 停止中\n' "$node"
    continue
  fi
  case "$(sql "$node" 'SELECT pg_is_in_recovery()')" in
    f) role="プライマリ（読み書き）" ;;
    t) role="複製（読み取り専用）" ;;
    *) role="起動中/応答なし" ;;
  esac
  docs=$(sql "$node" 'SELECT count(*) FROM confidential_docs')
  printf '%-5s %s  文書数=%s\n' "$node" "$role" "${docs:--}"
  if [ "$role" = "プライマリ（読み書き）" ]; then
    sql "$node" "SELECT '      → 複製先 ' || client_addr || '  状態=' || state || '  遅れ(バイト)=' ||
                        pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn) ||
                        '  遅れ(時間)=' || coalesce(replay_lag::text, '0')
                 FROM pg_stat_replication"
  fi
done
