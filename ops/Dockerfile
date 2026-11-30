FROM postgres:19-alpine@sha256:cac45fb483caee3668946088a1c0532db89d5285c28dbfeac889b4068296e06f
# gosu は使わない。古い Go で作られていて脆弱性スキャンに引っかかるので消す
RUN apk upgrade --no-cache && apk add --no-cache age curl bash && rm -f /usr/local/bin/gosu
COPY *.sh /ops/
RUN chmod 755 /ops/*.sh
ENV PATH="/ops:${PATH}"
# root では動かさない（DB を読んで保管庫に送るだけなので不要）
USER postgres
ENTRYPOINT []
CMD ["loop.sh"]
