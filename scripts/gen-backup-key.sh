#!/bin/bash
# バックアップ暗号化用の鍵（age）を作る
#   backup-keys/backup.key … 復号用の秘密鍵。Gitに上げない。本番ではオフライン（金庫・別の場所）に保管する
#   .env の BACKUP_RECIPIENT … 暗号化用の公開鍵。ops コンテナはこれしか持たないので、暗号化はできても復号はできない
set -euo pipefail
cd "$(dirname "$0")/.."
if [ -f backup-keys/backup.key ]; then echo "backup-keys/backup.key はもうあります"; exit 0; fi
mkdir -p backup-keys
MSYS_NO_PATHCONV=1 docker run --rm -v "$(pwd -W 2>/dev/null || pwd)/backup-keys:/out" "alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf" sh -euc '
  apk add -q --no-cache age >/dev/null; umask 077; age-keygen -o /out/backup.key 2>/dev/null'
pub=$(grep -o 'age1[0-9a-z]*' backup-keys/backup.key)
if grep -q '^BACKUP_RECIPIENT=' .env; then
  sed -i "s/^BACKUP_RECIPIENT=.*/BACKUP_RECIPIENT=$pub/" .env
else
  echo "BACKUP_RECIPIENT=$pub" >> .env
fi
echo "作成しました。公開鍵を .env の BACKUP_RECIPIENT に設定しました: $pub"
echo "秘密鍵 backup-keys/backup.key は復元のときだけ使います（なくすとバックアップを戻せません）"
