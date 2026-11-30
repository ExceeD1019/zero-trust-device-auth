FROM python:3.12-alpine@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89
RUN apk upgrade --no-cache && adduser -D -H -u 10001 vault && mkdir -p /data && chown vault /data
COPY vault.py /vault.py
USER vault
EXPOSE 8200
CMD ["python", "/vault.py"]
