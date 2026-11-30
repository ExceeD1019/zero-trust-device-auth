#!/bin/bash
# 監査ログの改ざんチェックを今すぐ実行する（ふだんは ops コンテナが5分ごとに実行している）
#   1. ハッシュチェーンの検査  2. 保管庫の控えとの照合  3. 問題なければ今の末尾を保管庫に控える
# 中身は ops/anchor.sh。控えは保管庫（追記のみ・削除の API なし）に置く
cd "$(dirname "$0")/.."
exec docker compose exec -T ops anchor.sh
