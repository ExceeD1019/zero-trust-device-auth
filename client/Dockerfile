FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e

# VPN経由の端末（remote-vpn）用に WireGuard のツールも入れておく（あわせて、OSパッケージに出ている修正版も当てる）
RUN apt-get update \
 && apt-get upgrade -y \
 && apt-get install -y --no-install-recommends wireguard-tools iproute2 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /client
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY cli.py entrypoint.sh ./
RUN chmod +x entrypoint.sh

ENTRYPOINT ["./entrypoint.sh"]
