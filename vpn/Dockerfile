FROM alpine:3.20

# wg: WireGuard の設定コマンド / iproute2: インターフェースとルート / iptables: 転送の制限
RUN apk add --no-cache wireguard-tools-wg iproute2 iptables

COPY entrypoint.sh peer.sh /usr/local/bin/
RUN chmod +x /usr/local/bin/entrypoint.sh /usr/local/bin/peer.sh

ENTRYPOINT ["entrypoint.sh"]
