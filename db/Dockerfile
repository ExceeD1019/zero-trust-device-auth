# DB1・DB2 共通の PostgreSQL。公式イメージに次の2つだけ手を加える
#   ・OSパッケージに出ている修正版を当てる
#   ・古い Go で作られた gosu を、OS 標準の setpriv を使う小さなスクリプトに置き換える
FROM postgres:19@sha256:4ea94de574c17f0372722806c949757050fbb1cd7648410fe45d6bba275cc00e
# gosu は上書きではなく一度消す（上書きだと古いバイナリが下の層に残り、スキャンにも残る）
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/* && rm /usr/local/bin/gosu
COPY gosu-shim.sh /usr/local/bin/gosu
RUN chmod 755 /usr/local/bin/gosu && gosu postgres true
