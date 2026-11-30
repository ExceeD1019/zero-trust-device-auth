#!/bin/bash
# 脆弱性スキャン（Trivy）
#   scripts/scan.sh          … このプロジェクトで使うコンテナイメージを全部スキャン（修正版が出ている HIGH / CRITICAL）
#   scripts/scan.sh config   … Dockerfile・compose の設定ミスと、秘密情報（パスワードや鍵）の書き込みをスキャン
# 見つかったら 1 で終わる。上流の修正待ちで受け入れたものは .trivyignore.yaml（期限つき）
# GitHub Actions でも同じものを実行している（.github/workflows/security.yml）
set -uo pipefail
cd "$(dirname "$0")/.."
TRIVY=aquasec/trivy:0.76.0@sha256:2416d1f74045b57274df1a340eee6b510cacd73c66a6ccb8da092b117eb7d222
SRC="$(pwd -W 2>/dev/null || pwd)"
trivy() { MSYS_NO_PATHCONV=1 docker run --rm -v trivy-cache:/root/.cache -v //var/run/docker.sock:/var/run/docker.sock \
  -v "$SRC:/src:ro" $TRIVY "$@"; }

if [ "${1:-images}" = config ]; then
  trivy fs --quiet --scanners misconfig,secret --exit-code 1 --ignorefile /src/.trivyignore.yaml \
    --skip-dirs /src/client/keys --skip-dirs /src/certs --skip-dirs /src/backup-keys --skip-dirs /src/vpn/data \
    --skip-files /src/.env /src
  exit $?
fi

docker compose --profile tools build >/dev/null 2>&1 || { echo "ビルドに失敗しました"; exit 1; }
ng=0
for img in $(docker compose --profile tools --profile tunnel config --images | sort -u); do
  out=$(trivy image --quiet --severity HIGH,CRITICAL --ignore-unfixed --ignorefile /src/.trivyignore.yaml \
        --exit-code 1 "$img"); status=$?
  if [ $status = 0 ]; then
    echo "OK  $img"
  else
    echo "NG  $img"; echo "$out" | grep -E "Total:|│ [A-Za-z0-9._+-]+ +│ CVE" | sed 's/^/    /'; ng=1
  fi
done
exit $ng
