FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

# wg: WireGuard の設定コマンド / iproute2: インターフェースとルート / iptables: 転送の制限
RUN apk upgrade --no-cache && apk add --no-cache wireguard-tools-wg iproute2 iptables

COPY entrypoint.sh peer.sh /usr/local/bin/
RUN chmod +x /usr/local/bin/entrypoint.sh /usr/local/bin/peer.sh

ENTRYPOINT ["entrypoint.sh"]
