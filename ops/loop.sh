#!/bin/bash
# 定期実行：監査ログの照合（ANCHOR_INTERVAL ごと）とバックアップ（BACKUP_INTERVAL ごと）
ANCHOR_INTERVAL=${ANCHOR_INTERVAL_SECONDS:-300}
BACKUP_INTERVAL=${BACKUP_INTERVAL_SECONDS:-21600}
next_backup=0
. /ops/common.sh
set +e
for _ in $(seq 30); do vault "$VAULT/anchors" >/dev/null 2>&1 && break; sleep 1; done   # 保管庫の起動を待つ
echo "ops: anchor every ${ANCHOR_INTERVAL}s, backup every ${BACKUP_INTERVAL}s"
while true; do
  anchor.sh || echo "!! 監査ログの検査で問題が見つかりました"
  if [ "$(date +%s)" -ge "$next_backup" ]; then
    backup.sh && next_backup=$(( $(date +%s) + BACKUP_INTERVAL )) || echo "!! バックアップに失敗しました（次の周期で再試行）"
  fi
  sleep "$ANCHOR_INTERVAL"
done
