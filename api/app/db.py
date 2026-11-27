import os

import psycopg
from psycopg.rows import dict_row

DB1_DSN = os.environ["DB1_DSN"]
DB2_READER_DSN = os.environ["DB2_READER_DSN"]
DB2_WRITER_DSN = os.environ["DB2_WRITER_DSN"]


def connect_db1() -> psycopg.Connection:
    """DB1に接続する。with文で使うと終了時にcommit/closeされる。"""
    return psycopg.connect(DB1_DSN, row_factory=dict_row)


def connect_db2_reader() -> psycopg.Connection:
    """DB2に閲覧専用ユーザー（SELECTのみ）で接続する。"""
    return psycopg.connect(DB2_READER_DSN, row_factory=dict_row)


def connect_db2_writer() -> psycopg.Connection:
    """DB2に書き込み用ユーザーで接続する。編集が許可されたときだけ使う。"""
    return psycopg.connect(DB2_WRITER_DSN, row_factory=dict_row)
