import os

import psycopg
from psycopg.rows import dict_row

DB1_DSN = os.environ["DB1_DSN"]
DB2_READER_DSN = os.environ["DB2_READER_DSN"]
DB2_WRITER_DSN = os.environ["DB2_WRITER_DSN"]


def connect_db1() -> psycopg.Connection:
    """DB1に接続する。with文で使うと終了時にcommit/closeされる。"""
    return psycopg.connect(DB1_DSN, row_factory=dict_row)


def connect_db2_reader(fresh: bool = False) -> psycopg.Connection:
    """DB2に閲覧専用ユーザー（SELECTのみ）で接続する。

    普段は複製（standby）から読む。複製はほんの少し遅れることがあるので、
    編集のために読むとき（fresh=True）は、必ずプライマリから最新を読む。
    """
    extra = {"target_session_attrs": "read-write"} if fresh else {}
    return psycopg.connect(DB2_READER_DSN, row_factory=dict_row, **extra)


def connect_db2_writer() -> psycopg.Connection:
    """DB2に書き込み用ユーザーで接続する。編集が許可されたときだけ使う。"""
    return psycopg.connect(DB2_WRITER_DSN, row_factory=dict_row)
