"""追記専用の保管庫（WORM ストレージの代わり）。

監査ログの「控え」とバックアップを、DB や API とは別の場所に置くためのもの。
・追加と読み出しだけができる。上書き・削除の API はそもそも存在しない
・バックアップは保管期限（RETENTION_DAYS）を過ぎたものを、保管庫自身が消す（最新 MIN_KEEP 件は必ず残す）
・DB・API とは別のネットワーク（vault）にいて、届くのは運用コンテナ（ops）だけ
本番では、S3 の Object Lock（コンプライアンスモード）や Azure の不変ストレージなど、
管理者でも期限まで消せないストレージを、別のアカウントに用意して使う。
"""
import hmac
import json
import os
import re
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

DATA = Path(os.environ.get("VAULT_DATA", "/data"))
TOKEN = os.environ["VAULT_TOKEN"].encode()
RETENTION_DAYS = int(os.environ.get("RETENTION_DAYS", "30"))
MIN_KEEP = int(os.environ.get("MIN_KEEP", "3"))
MAX_BACKUP_BYTES = 500 * 1024 * 1024

ANCHORS = DATA / "anchors.log"
BACKUPS = DATA / "backups"
BACKUP_NAME = re.compile(r"(db1|db2)-\d{8}T\d{6}Z\.dump\.age")
ANCHOR_LINE = re.compile(r"\d+ [0-9a-f]{64}")
lock = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    server_version = "vault"
    sys_version = ""

    def reply(self, code: int, body: bytes = b"", ctype: str = "application/json") -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def authorized(self) -> bool:
        given = self.headers.get("Authorization", "").removeprefix("Bearer ").encode()
        if hmac.compare_digest(given, TOKEN):
            return True
        self.reply(401, b'{"detail":"unauthorized"}')
        return False

    def do_GET(self):
        if not self.authorized():
            return
        if self.path == "/anchors":
            self.reply(200, ANCHORS.read_bytes() if ANCHORS.exists() else b"", "text/plain")
        elif self.path == "/backups":
            items = [{"name": p.name, "bytes": p.stat().st_size, "stored_at": int(p.stat().st_mtime)}
                     for p in sorted(BACKUPS.glob("*.age"))]
            self.reply(200, json.dumps(items).encode())
        elif self.path.startswith("/backups/") and BACKUP_NAME.fullmatch(self.path[9:]):
            path = BACKUPS / self.path[9:]
            if not path.exists():
                return self.reply(404, b'{"detail":"not found"}')
            self.reply(200, path.read_bytes(), "application/octet-stream")
        else:
            self.reply(404, b'{"detail":"not found"}')

    def do_POST(self):
        """控えの追記。1行 = '<監査ログのid> <その行のハッシュ>'。保管庫の時刻を付けて末尾に足すだけ"""
        if not self.authorized():
            return
        if self.path != "/anchors":
            return self.reply(404, b'{"detail":"not found"}')
        line = self.rfile.read(min(int(self.headers.get("Content-Length", 0)), 200)).decode().strip()
        if not ANCHOR_LINE.fullmatch(line):
            return self.reply(400, b'{"detail":"expected: <id> <sha256 hex>"}')
        with lock, open(ANCHORS, "a") as f:   # 追記モードでしか開かない
            f.write(f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {line}\n")
        self.reply(201, b'{"stored":true}')

    def do_PUT(self):
        """バックアップの保存。同じ名前がすでにあれば 409（上書きはできない）"""
        if not self.authorized():
            return
        name = self.path[9:] if self.path.startswith("/backups/") else ""
        if not BACKUP_NAME.fullmatch(name):
            return self.reply(400, b'{"detail":"bad backup name"}')
        size = int(self.headers.get("Content-Length", "-1"))
        if not 0 < size <= MAX_BACKUP_BYTES:
            return self.reply(411, b'{"detail":"Content-Length required (max 500MB)"}')
        BACKUPS.mkdir(exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=BACKUPS, delete=False) as tmp:
            remaining = size
            while remaining:
                chunk = self.rfile.read(min(remaining, 1 << 20))
                if not chunk:
                    break
                tmp.write(chunk)
                remaining -= len(chunk)
        tmp_path = Path(tmp.name)
        if remaining:
            tmp_path.unlink()
            return self.reply(400, b'{"detail":"incomplete upload"}')
        tmp_path.chmod(0o400)
        try:
            os.link(tmp_path, BACKUPS / name)   # 同じ名前があれば失敗する（＝上書きしない）
        except FileExistsError:
            return self.reply(409, b'{"detail":"already exists; backups cannot be overwritten"}')
        finally:
            tmp_path.unlink()
        self.reply(201, b'{"stored":true}')

    def log_message(self, fmt, *args):
        print(f"{self.address_string()} {fmt % args}", flush=True)


def retention_loop() -> None:
    """保管期限を過ぎたバックアップを消す。消すのは保管庫自身だけ（外からは消せない）"""
    while True:
        files = sorted(BACKUPS.glob("*.age"), key=lambda p: p.stat().st_mtime)
        for db in ("db1", "db2"):
            mine = [p for p in files if p.name.startswith(db + "-")]
            for p in mine[:-MIN_KEEP] if MIN_KEEP else mine:
                if time.time() - p.stat().st_mtime > RETENTION_DAYS * 86400:
                    p.unlink()
                    print(f"retention: removed {p.name}", flush=True)
        time.sleep(3600)


if __name__ == "__main__":
    BACKUPS.mkdir(parents=True, exist_ok=True)
    threading.Thread(target=retention_loop, daemon=True).start()
    print(f"vault ready (retention {RETENTION_DAYS} days, keep at least {MIN_KEEP})", flush=True)
    ThreadingHTTPServer(("0.0.0.0", 8200), Handler).serve_forever()
