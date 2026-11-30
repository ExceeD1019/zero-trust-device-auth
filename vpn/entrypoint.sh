#!/bin/sh
# VPNゲートウェイの起動。
# 社外ネットワークで WireGuard を待ち受け、トンネルから来た通信を社内ネットワークの nginx にだけ通す。
set -eu

DATA=/data
VPN_ADDR=${VPN_ADDR:-10.13.13.1/24}
NGINX_IP=${NGINX_IP:-172.30.1.10}

umask 077
mkdir -p "$DATA/peers"

# サーバーの鍵（初回だけ作る。秘密鍵はコンテナの外の vpn/data に保存し、Gitには上げない）
[ -f "$DATA/server.key" ] || wg genkey > "$DATA/server.key"
wg pubkey < "$DATA/server.key" > "$DATA/server.pub"

# WireGuard のインターフェースを作る
ip link show wg0 >/dev/null 2>&1 || ip link add wg0 type wireguard
wg set wg0 listen-port 51820 private-key "$DATA/server.key"
ip addr replace "$VPN_ADDR" dev wg0
ip link set wg0 up

# 登録済みの端末（peer）を読み込む。各端末に使ってよいVPN内IPは1つだけ（/32）
for pub in "$DATA"/peers/*.pub; do
  [ -e "$pub" ] || continue
  wg set wg0 peer "$(cat "$pub")" allowed-ips "$(cat "${pub%.pub}.ip")/32"
done

# 転送ルール：VPNから先は nginx の443番（HTTPS）だけ。それ以外（DB・APIの直接アクセスなど）は落とす
iptables -P FORWARD DROP
iptables -F FORWARD
iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A FORWARD -i wg0 -d "$NGINX_IP" -p tcp --dport 443 -j ACCEPT
iptables -A FORWARD -i wg0 -j LOG --log-prefix "vpn-drop: " 2>/dev/null || true

echo "VPN gateway ready: $(cat "$DATA/server.pub") / $(ls "$DATA"/peers/*.pub 2>/dev/null | wc -l) peer(s)"

trap 'exit 0' TERM INT
sleep infinity &
wait
