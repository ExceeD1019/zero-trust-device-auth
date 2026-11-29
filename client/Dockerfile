FROM python:3.12-slim

# VPN経由の端末（remote-vpn）用に WireGuard のツールも入れておく
RUN apt-get update \
 && apt-get install -y --no-install-recommends wireguard-tools iproute2 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /client
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY cli.py entrypoint.sh ./
RUN chmod +x entrypoint.sh

ENTRYPOINT ["./entrypoint.sh"]
