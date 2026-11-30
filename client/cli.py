"""端末側のCLI。鍵の生成・端末登録・ログイン・DB1/DB2の操作・権限管理を行う。

秘密鍵と端末情報は /keys/<端末名>/（ホストの client/keys/<端末名>/）に保存する。秘密鍵はサーバーへ送らない。
秘密鍵はパスフレーズで暗号化して保存する。社内では鍵だけでログインできるので、
PCごと盗まれてもパスフレーズを知らなければ使えないようにするため（パスフレーズはサーバーには送らない）。
毎回の入力を省くときは環境変数 KEY_PASSPHRASE で渡す。
どの端末として動くかは環境変数 DEVICE で選ぶ（例: -e DEVICE=bob-laptop）。省略時は "default"。

使い方:
  keygen                         端末の鍵ペアを作る（秘密鍵はパスフレーズで暗号化して保存）
  protect-key                    暗号化していない古い秘密鍵を、パスフレーズで暗号化し直す
  register <username> <端末名>    公開鍵をサーバーに登録する
  login                          鍵で署名してログインする（社外ならパスワードも聞かれる）
  me                             自分の権限・接続元ネットワークを表示
  devices                        自分の端末の一覧（承認待ち・有効・失効）
  approve-device <端末id>         承認待ちの端末を承認（本人の別端末 か admin）
  revoke-device <端末id>          端末を失効させる（本人 か admin）

  notes                          DB1の業務メモ一覧
  add-note <タイトル> <本文>       DB1に業務メモを追加

  docs                           DB2の文書一覧を画像で取得（/out に保存）
  doc <id>                       DB2の文書を画像で取得（/out に保存）
  doc-raw <id>                   DB2の文書を文字で取得（db2_editor＋社内のみ）
  doc-add <タイトル> <本文>        DB2に文書を追加（db2_editor＋社内のみ）
  doc-edit <id> <タイトル> <本文>  DB2の文書を編集（db2_editor＋社内のみ）

  request <文書id> <理由>          社外からの編集許可を申請（db2_editor のみ）
  my-requests                    自分の申請の一覧

  users                          ユーザーと権限の一覧（admin のみ）
  grant <username> <role>        権限を付与（admin のみ）
  revoke <username> <role>       権限を剥奪（admin のみ）
  requests                       全員の申請の一覧（admin のみ）
  approve <申請id> [コメント]      申請を承認（admin のみ・自分の申請は不可）
  reject <申請id> [コメント]       申請を却下（admin のみ・自分の申請は不可）
  revoke-permit <申請id>          承認済みの許可を取り消す（admin のみ）
  pending-devices                承認待ちの端末の一覧（admin のみ）
  audit [件数]                   監査ログ（admin のみ）
"""
import base64
import getpass
import hashlib
import json
import os
import secrets
import ssl
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

API_URL = os.environ.get("API_URL", "https://nginx")
# nginx の証明書は、ローカルCA（CA_FILE）で検証する。検証を省略（verify=False 相当）はしない
TLS = ssl.create_default_context(cafile=os.environ.get("CA_FILE"))
DEVICE = os.environ.get("DEVICE", "default")
KEY_DIR = Path(os.environ.get("KEY_DIR", "/keys")) / DEVICE
OUT_DIR = Path(os.environ.get("OUT_DIR", "/out"))
PRIVATE_KEY = KEY_DIR / "device.key"
DEVICE_INFO = KEY_DIR / "device.json"
SESSION = KEY_DIR / "session.json"


def call(method: str, path: str, body: dict | None = None, token: str | None = None,
         raw: bool = False):
    req = urllib.request.Request(API_URL + path, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
        req.add_header("X-Device-Proof", device_proof(method, path, token))
    data = json.dumps(body).encode() if body is not None else None
    try:
        with urllib.request.urlopen(req, data, timeout=10, context=TLS) as res:
            content = res.read()
            return content if raw else json.loads(content)
    except urllib.error.HTTPError as e:
        sys.exit(f"error {e.code}: {e.read().decode()}")
    except (urllib.error.URLError, TimeoutError) as e:
        # VPNが切れている・社内の入口に届かない、など
        sys.exit(f"error: {API_URL} に接続できません（{getattr(e, 'reason', e)}）")


def device_proof(method: str, path: str, token: str) -> str:
    """リクエストごとに端末の鍵で署名した「端末の証明」を作る（api/app/security.py の proof_message と対応）。
    トークンを盗まれても、この端末の秘密鍵がなければ使えない。"""
    ts = str(int(time.time()))
    jti = secrets.token_hex(16)
    message = (f"device-proof-v1|{method}|{path}|{ts}|{jti}|"
               f"{hashlib.sha256(token.encode()).hexdigest()}").encode()
    return f"{ts}:{jti}:{base64.b64encode(load_private_key().sign(message)).decode()}"


def show(obj) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2, default=str))


def load_json(path: Path) -> dict:
    if not path.exists():
        sys.exit(f"[{DEVICE}] {path.name} がありません。先に keygen / register / login を実行してください")
    return json.loads(path.read_text())


def token() -> str:
    return load_json(SESSION)["token"]


# ------------------------------------------------------------ 鍵・登録・ログイン

MIN_PASSPHRASE = 8


def new_passphrase() -> bytes:
    phrase = os.environ.get("KEY_PASSPHRASE")
    if phrase is None:
        phrase = getpass.getpass("鍵のパスフレーズ（新規）: ")
        if getpass.getpass("鍵のパスフレーズ（確認）: ") != phrase:
            sys.exit("2回の入力が一致しません")
    if len(phrase) < MIN_PASSPHRASE:
        sys.exit(f"パスフレーズは {MIN_PASSPHRASE} 文字以上にしてください")
    return phrase.encode()


def save_private_key(key: Ed25519PrivateKey, passphrase: bytes) -> None:
    # PKCS#8 の暗号化（パスフレーズから鍵を作って AES-256 で暗号化する）
    PRIVATE_KEY.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(passphrase),
    ))
    PRIVATE_KEY.chmod(0o600)  # 持ち主以外は読めないようにする


def cmd_keygen() -> None:
    if PRIVATE_KEY.exists():
        sys.exit(f"[{DEVICE}] 鍵はすでにあります（作り直す場合は client/keys/{DEVICE}/ を消してください）")
    passphrase = new_passphrase()
    KEY_DIR.mkdir(parents=True, exist_ok=True)
    save_private_key(Ed25519PrivateKey.generate(), passphrase)
    print(f"[{DEVICE}] 鍵ペアを作成しました（秘密鍵はパスフレーズで暗号化済み）")


_private_key: Ed25519PrivateKey | None = None


def load_private_key() -> Ed25519PrivateKey:
    global _private_key
    if _private_key is not None:
        return _private_key
    if not PRIVATE_KEY.exists():
        sys.exit(f"[{DEVICE}] 秘密鍵がありません。先に keygen を実行してください")
    data = PRIVATE_KEY.read_bytes()
    if b"ENCRYPTED" not in data:
        print(f"[{DEVICE}] 注意: 秘密鍵が暗号化されていません（protect-key で暗号化できます）", file=sys.stderr)
        _private_key = serialization.load_pem_private_key(data, password=None)
        return _private_key
    phrase = os.environ.get("KEY_PASSPHRASE") or getpass.getpass(f"[{DEVICE}] 鍵のパスフレーズ: ")
    try:
        _private_key = serialization.load_pem_private_key(data, password=phrase.encode())
    except ValueError:
        sys.exit(f"[{DEVICE}] パスフレーズが違います")
    return _private_key


def cmd_protect_key() -> None:
    if not PRIVATE_KEY.exists():
        sys.exit(f"[{DEVICE}] 秘密鍵がありません")
    if b"ENCRYPTED" in PRIVATE_KEY.read_bytes():
        sys.exit(f"[{DEVICE}] 秘密鍵はすでに暗号化されています")
    key = serialization.load_pem_private_key(PRIVATE_KEY.read_bytes(), password=None)
    save_private_key(key, new_passphrase())
    print(f"[{DEVICE}] 秘密鍵をパスフレーズで暗号化しました（鍵そのものは同じなので、登録し直す必要はありません）")


def cmd_register(username: str, device_name: str) -> None:
    public_pem = load_private_key().public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    password = getpass.getpass("password: ")
    res = call("POST", "/devices", {
        "username": username, "password": password,
        "device_name": device_name, "public_key": public_pem,
    })
    DEVICE_INFO.write_text(json.dumps({"username": username, "device_id": res["device_id"]}))
    print(f"[{DEVICE}] 端末を登録しました (device_id={res['device_id']})")
    print("  この端末は承認待ちです。管理者か、承認済みの別の端末で approve-device "
          f"{res['device_id']} を実行すると使えるようになります")


def cmd_login() -> None:
    info = load_json(DEVICE_INFO)
    ch = call("POST", "/auth/challenge", {"username": info["username"], "device_id": info["device_id"]})
    # サーバーと同じ形式のメッセージに署名する（security.challenge_message と対応）
    message = f"device-auth-v1|{ch['challenge_id']}|{ch['nonce']}".encode()
    signature = base64.b64encode(load_private_key().sign(message)).decode()
    password = None
    if ch["password_required"]:
        print(f"接続元: {ch['network']} → パスワードも必要です")
        password = getpass.getpass("password: ")
    else:
        print(f"接続元: {ch['network']} → 端末の鍵だけでログインします")
    res = call("POST", "/auth/verify", {
        "challenge_id": ch["challenge_id"], "signature": signature, "password": password,
    })
    SESSION.write_text(json.dumps(res))
    SESSION.chmod(0o600)
    print(f"[{DEVICE}] ログインしました（有効期限 {res['expires_at']}）")


def cmd_me() -> None:
    show(call("GET", "/me", token=token()))


# ------------------------------------------------------------ DB1

def cmd_notes() -> None:
    show(call("GET", "/db1/notes", token=token()))


def cmd_add_note(title: str, body: str) -> None:
    show(call("POST", "/db1/notes", {"title": title, "body": body}, token=token()))


# ------------------------------------------------------------ DB2

def save_image(name: str, data: bytes) -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    path = OUT_DIR / f"{DEVICE}-{name}.png"
    path.write_bytes(data)
    print(f"画像を保存しました: client/out/{path.name}")


def cmd_docs() -> None:
    save_image("docs", call("GET", "/db2/docs", token=token(), raw=True))


def cmd_doc(doc_id: str) -> None:
    save_image(f"doc{doc_id}", call("GET", f"/db2/docs/{doc_id}", token=token(), raw=True))


def cmd_doc_raw(doc_id: str) -> None:
    show(call("GET", f"/db2/docs/{doc_id}/raw", token=token()))


def cmd_doc_add(title: str, body: str) -> None:
    show(call("POST", "/db2/docs", {"title": title, "body": body}, token=token()))


def cmd_doc_edit(doc_id: str, title: str, body: str) -> None:
    show(call("PUT", f"/db2/docs/{doc_id}", {"title": title, "body": body}, token=token()))


# ------------------------------------------------------------ 権限管理

def cmd_devices() -> None:
    show(call("GET", "/devices", token=token()))


def cmd_approve_device(device_id: str) -> None:
    show(call("POST", f"/devices/{device_id}/approve", token=token()))


def cmd_revoke_device(device_id: str) -> None:
    show(call("POST", f"/devices/{device_id}/revoke", token=token()))


def cmd_pending_devices() -> None:
    show(call("GET", "/admin/devices?pending_only=true", token=token()))


def cmd_users() -> None:
    show(call("GET", "/admin/users", token=token()))


def cmd_grant(username: str, role: str) -> None:
    show(call("PUT", f"/admin/users/{username}/roles/{role}", token=token()))


def cmd_revoke(username: str, role: str) -> None:
    show(call("DELETE", f"/admin/users/{username}/roles/{role}", token=token()))


# ------------------------------------------------------------ 編集申請

def cmd_request(doc_id: str, reason: str) -> None:
    show(call("POST", "/db2/requests", {"doc_id": int(doc_id), "reason": reason}, token=token()))


def cmd_my_requests() -> None:
    show(call("GET", "/db2/requests", token=token()))


def cmd_requests() -> None:
    show(call("GET", "/admin/requests", token=token()))


def cmd_approve(request_id: str, comment: str | None = None) -> None:
    show(call("POST", f"/admin/requests/{request_id}/approve", {"comment": comment}, token=token()))


def cmd_reject(request_id: str, comment: str | None = None) -> None:
    show(call("POST", f"/admin/requests/{request_id}/reject", {"comment": comment}, token=token()))


def cmd_revoke_permit(request_id: str) -> None:
    show(call("POST", f"/admin/requests/{request_id}/revoke", {"comment": None}, token=token()))


def cmd_audit(limit: str = "30") -> None:
    for row in reversed(call("GET", f"/admin/audit-logs?limit={int(limit)}", token=token())):
        print(f"{row['at'][11:19]} {row['username'] or '-':8} {row['network']:7} "
              f"{row['action']:16} {row['result']:7} {row['target'] or ''}")


COMMANDS = {
    "keygen": (cmd_keygen, 0),
    "protect-key": (cmd_protect_key, 0),
    "register": (cmd_register, 2),
    "login": (cmd_login, 0),
    "me": (cmd_me, 0),
    "devices": (cmd_devices, 0),
    "approve-device": (cmd_approve_device, 1),
    "revoke-device": (cmd_revoke_device, 1),
    "pending-devices": (cmd_pending_devices, 0),
    "notes": (cmd_notes, 0),
    "add-note": (cmd_add_note, 2),
    "docs": (cmd_docs, 0),
    "doc": (cmd_doc, 1),
    "doc-raw": (cmd_doc_raw, 1),
    "doc-add": (cmd_doc_add, 2),
    "doc-edit": (cmd_doc_edit, 3),
    "users": (cmd_users, 0),
    "grant": (cmd_grant, 2),
    "revoke": (cmd_revoke, 2),
    "request": (cmd_request, 2),
    "my-requests": (cmd_my_requests, 0),
    "requests": (cmd_requests, 0),
    "approve": (cmd_approve, (1, 2)),
    "reject": (cmd_reject, (1, 2)),
    "revoke-permit": (cmd_revoke_permit, 1),
    "audit": (cmd_audit, (0, 1)),
}

if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in COMMANDS:
        sys.exit(__doc__)
    func, nargs = COMMANDS[sys.argv[1]]
    lo, hi = nargs if isinstance(nargs, tuple) else (nargs, nargs)
    if not lo <= len(sys.argv) - 2 <= hi:
        sys.exit(__doc__)
    func(*sys.argv[2:])
