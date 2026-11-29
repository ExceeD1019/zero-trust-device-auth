#!/bin/sh
# VPN_PEER が指定されていれば、先に WireGuard でVPNにつないでからコマンドを実行する
set -e

if [ -n "${VPN_PEER:-}" ]; then
  conf="/vpn/$VPN_PEER.conf"
  [ -f "$conf" ] || { echo "VPNの設定がありません: $conf（docker compose exec vpn peer.sh add $VPN_PEER）" >&2; exit 1; }
  mkdir -p /etc/wireguard
  install -m 600 "$conf" /etc/wireguard/wg0.conf
  wg-quick up wg0 >/dev/null 2>&1 || { echo "VPNに接続できませんでした" >&2; exit 1; }
fi

exec python cli.py "$@"
