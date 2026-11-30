FROM postgres:16-alpine@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d
# gosu は使わない。古い Go で作られていて脆弱性スキャンに引っかかるので消す
RUN apk upgrade --no-cache && apk add --no-cache age curl bash && rm -f /usr/local/bin/gosu
COPY *.sh /ops/
RUN chmod 755 /ops/*.sh
ENV PATH="/ops:${PATH}"
# root では動かさない（DB を読んで保管庫に送るだけなので不要）
USER postgres
ENTRYPOINT []
CMD ["loop.sh"]
