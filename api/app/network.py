"""接続元IPから社内/社外を判定する。

端末の自己申告（ヘッダーなど）は信用しない。
nginx（信頼できるプロキシ）を経由したリクエストだけ、nginxが付けた X-Real-IP を使う。
nginxは端末が送ってきた X-Real-IP を上書きするので、端末が偽装しても効かない。
"""
import ipaddress
import os

from fastapi import Request

TRUSTED_PROXY = os.environ["TRUSTED_PROXY"]
INTERNAL_NETWORKS = [
    ipaddress.ip_network(n.strip()) for n in os.environ["INTERNAL_NETWORKS"].split(",")
]

OFFICE = "office"
OUTSIDE = "outside"


def client_ip(request: Request) -> str:
    peer = request.client.host if request.client else ""
    if peer == TRUSTED_PROXY:
        return request.headers.get("x-real-ip", peer)
    # nginxを通っていない接続は、ヘッダーを無視して接続相手のIPそのものを使う
    return peer


def classify(ip: str) -> str:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return OUTSIDE
    # 社内として扱うのは決められた範囲だけ。それ以外はすべて社外（安全側）
    return OFFICE if any(addr in net for net in INTERNAL_NETWORKS) else OUTSIDE


def network_of(request: Request) -> tuple[str, str]:
    ip = client_ip(request)
    return ip, classify(ip)
