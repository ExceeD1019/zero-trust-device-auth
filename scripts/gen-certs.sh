#!/bin/bash
# HTTPS用の証明書を作る（自分専用の認証局＝ローカルCA と、nginx のサーバー証明書）
#   scripts/gen-certs.sh          … certs/ が無ければ作る
#   scripts/gen-certs.sh --force  … 作り直す
#
# CA には「名前の制約（nameConstraints）」を付け、このデモで使う名前とIPにしか証明書を出せないようにする。
# 万一 CA の秘密鍵が漏れても、他のサイト（銀行など）の偽の証明書は作れない（ブラウザが拒否する）。
# 秘密鍵（*.key）は certs/ に置き、Gitには上げない。
set -euo pipefail
cd "$(dirname "$0")/.."

if [ -f certs/server.crt ] && [ "${1:-}" != "--force" ]; then
  echo "certs/ はもうあります（作り直すときは --force）"; exit 0
fi
mkdir -p certs

MSYS_NO_PATHCONV=1 docker run --rm -v "$(pwd -W 2>/dev/null || pwd)/certs:/out" "alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf" sh -euc '
apk add -q --no-cache openssl >/dev/null
cd /out
umask 077

# 1. ローカルCA（P-256 の楕円曲線鍵、有効期限 約2年）
openssl req -x509 -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -keyout ca.key -out ca.crt -days 825 -subj "/CN=Device Auth Demo Local CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "nameConstraints=critical,permitted;DNS:localhost,permitted;DNS:nginx,permitted;IP:127.0.0.0/255.0.0.0,permitted;IP:172.30.0.0/255.255.0.0" \
  2>/dev/null

# 2. nginx のサーバー証明書（PCのブラウザ・コンテナ・VPN のどの宛先名でも通るように）
openssl req -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -keyout server.key -out server.csr -subj "/CN=nginx" 2>/dev/null
cat > server.ext <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,DNS:nginx,IP:127.0.0.1,IP:172.30.1.10
EOF
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out server.crt -days 397 -sha256 -extfile server.ext 2>/dev/null
rm -f server.csr server.ext ca.srl
chmod 644 ca.crt server.crt   # 証明書は公開してよい。秘密鍵（*.key）は 600 のまま（nginx は起動時に root で読む）
'
echo "作成しました:"
ls certs
echo
echo "PCのブラウザで警告を出さないようにするには、certs/ca.crt を「信頼されたルート証明機関」に入れる（README参照）"
