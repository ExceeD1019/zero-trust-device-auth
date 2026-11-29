#!/bin/sh
# VPN端末（peer）の管理
#   peer.sh add <name>     端末を追加し、端末用の設定ファイル /data/peers/<name>.conf を作る
#   peer.sh remove <name>  端末を削除（すぐにVPNに入れなくなる）
#   peer.sh list           登録済みの端末と最後の通信時刻
set -eu

DATA=/data
ENDPOINT=${VPN_ENDPOINT:-172.30.2.20:51820}
NGINX_IP=${NGINX_IP:-172.30.1.10}
umask 077

die() { echo "error: $*" >&2; exit 1; }
check_name() { echo "$1" | grep -Eq '^[A-Za-z0-9_-]{1,32}$' || die "name must be A-Z a-z 0-9 _ - (max 32)"; }
running() { ip link show wg0 >/dev/null 2>&1; }

case "${1:-}" in
  add)
    name=${2:-}; check_name "$name"
    [ -e "$DATA/peers/$name.pub" ] && die "peer '$name' already exists"
    # 空いているVPN内IPを探す（.1 はゲートウェイ）
    ip=""
    for i in $(seq 2 254); do
      cand="10.13.13.$i"
      grep -qx "$cand" "$DATA"/peers/*.ip 2>/dev/null || { ip=$cand; break; }
    done
    [ -n "$ip" ] || die "no free address"
    key=$(wg genkey)
    echo "$key" | wg pubkey > "$DATA/peers/$name.pub"
    echo "$ip" > "$DATA/peers/$name.ip"
    # 端末側の設定。AllowedIPs は社内の入口(nginx)だけ＝それ以外の通信はVPNに流さない（スプリットトンネル）
    cat > "$DATA/peers/$name.conf" <<EOF
[Interface]
PrivateKey = $key
Address = $ip/32

[Peer]
PublicKey = $(cat "$DATA/server.pub")
Endpoint = $ENDPOINT
AllowedIPs = $NGINX_IP/32
PersistentKeepalive = 25
EOF
    running && wg set wg0 peer "$(cat "$DATA/peers/$name.pub")" allowed-ips "$ip/32"
    echo "added $name ($ip)"
    ;;
  remove)
    name=${2:-}; check_name "$name"
    [ -e "$DATA/peers/$name.pub" ] || die "peer '$name' not found"
    running && wg set wg0 peer "$(cat "$DATA/peers/$name.pub")" remove
    rm -f "$DATA/peers/$name.pub" "$DATA/peers/$name.ip" "$DATA/peers/$name.conf"
    echo "removed $name"
    ;;
  list)
    for pub in "$DATA"/peers/*.pub; do
      [ -e "$pub" ] || continue
      name=$(basename "$pub" .pub)
      hs=$(wg show wg0 latest-handshakes 2>/dev/null | awk -v k="$(cat "$pub")" '$1==k {print $2}')
      if [ -n "$hs" ] && [ "$hs" != 0 ]; then last=$(date -d "@$hs" '+%F %T' 2>/dev/null || echo "$hs"); else last="-"; fi
      echo "$name  $(cat "${pub%.pub}.ip")  last handshake: $last"
    done
    ;;
  *)
    sed -n '2,6p' "$0"; exit 1
    ;;
esac
