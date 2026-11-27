#!/bin/bash
# DB2（機密用）の初期化。コンテナ初回起動時に1回だけ実行される。
# APIは用途ごとに別のDBユーザーで接続する（閲覧用は SELECT しかできない）。
# 万一閲覧の処理にバグがあっても、DBの側で書き込みを拒否できるようにするため。
set -euo pipefail

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<SQL
CREATE TABLE confidential_docs (
    id         SERIAL PRIMARY KEY,
    title      TEXT NOT NULL,
    body       TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE ROLE app_reader LOGIN PASSWORD '${DB2_READER_PASSWORD}';
CREATE ROLE app_writer LOGIN PASSWORD '${DB2_WRITER_PASSWORD}';

GRANT SELECT ON confidential_docs TO app_reader;
GRANT SELECT, INSERT, UPDATE ON confidential_docs TO app_writer;
GRANT USAGE ON SEQUENCE confidential_docs_id_seq TO app_writer;
SQL
