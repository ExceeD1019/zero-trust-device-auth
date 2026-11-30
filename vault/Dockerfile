FROM python:3.15-alpine@sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd
RUN apk upgrade --no-cache && adduser -D -H -u 10001 vault && mkdir -p /data && chown vault /data
COPY vault.py /vault.py
USER vault
EXPOSE 8200
CMD ["python", "/vault.py"]
