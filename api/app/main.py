import os
import re
import secrets
import time
from datetime import datetime, timedelta, timezone

import psycopg
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from .audit import audit
from .db import connect_db1, connect_db2_reader, connect_db2_writer
from .network import OFFICE, OUTSIDE, network_of
from .render import render_png
from .security import (
    challenge_message,
    new_token,
    parse_public_key,
    proof_message,
    verify_password,
    verify_signature,
)

TOKEN_TTL = timedelta(minutes=int(os.environ.get("TOKEN_TTL_MINUTES", "30")))
CHALLENGE_TTL = timedelta(seconds=60)
PERMIT_TTL = timedelta(minutes=int(os.environ.get("PERMIT_TTL_MINUTES", "30")))
ROLES = {"admin", "db2_editor"}

app = FastAPI(title="Device Auth Portfolio - Step 5")


@app.exception_handler(psycopg.OperationalError)
def db_unavailable(request: Request, exc: psycopg.OperationalError):
    """DBにつながらない（プライマリ停止中など）ときは 500 ではなく 503 を返す。内部の詳細は返さない。"""
    return JSONResponse(status_code=503, content={"detail": "database temporarily unavailable"})

AUTH_FAILED = HTTPException(status_code=401, detail="authentication failed")
AUTH_LOCKED = HTTPException(status_code=429, detail="too many failed attempts; try again later")

# 失敗が続いたときのロック（総当たり対策）。他人が「わざと失敗して本人を締め出す」のに使えないよう、2種類に分ける
#   ・端末登録（パスワードだけで試せる）… 同じユーザー名×同じ接続元IP で数える。
#     別のIPからの失敗では本人はロックされない。IPを変えながらの総当たりは、ユーザー名全体の上限で止める（登録だけを止める）
#   ・ログイン … 承認済み端末の正しい署名が通ったあとのパスワード違いだけを数える。
#     端末の鍵を持たない人はここまで来られないので、他人がログインをロックすることはできない
LOCKOUT_THRESHOLD = int(os.environ.get("LOCKOUT_THRESHOLD", "5"))
REGISTER_ACCOUNT_THRESHOLD = int(os.environ.get("REGISTER_ACCOUNT_THRESHOLD", "20"))
LOCKOUT_WINDOW = timedelta(minutes=int(os.environ.get("LOCKOUT_MINUTES", "15")))


class DeviceRegisterRequest(BaseModel):
    username: str
    password: str
    device_name: str
    public_key: str  # PEM


class ChallengeRequest(BaseModel):
    username: str
    device_id: int


class VerifyRequest(BaseModel):
    challenge_id: str
    signature: str  # base64
    password: str | None = None


class NoteIn(BaseModel):
    title: str
    body: str


class DocIn(BaseModel):
    title: str
    body: str


class EditRequestIn(BaseModel):
    doc_id: int
    reason: str = Field(min_length=1, max_length=500)


class DecisionIn(BaseModel):
    comment: str | None = Field(default=None, max_length=500)


# ---------------------------------------------------------------- 認証まわり

def register_locked(conn, username: str, ip: str) -> bool:
    """端末登録のロック。存在しないユーザー名でも同じように数えるので、ロックの有無からユーザーの存在はわからない。"""
    row = conn.execute(
        """SELECT count(*) FILTER (WHERE ip = %s) AS same_ip, count(*) AS total FROM audit_logs
           WHERE username = %s AND action = 'device.register' AND result = 'failed'
             AND at > now() - %s""",
        (ip, username, LOCKOUT_WINDOW),
    ).fetchone()
    return row["same_ip"] >= LOCKOUT_THRESHOLD or row["total"] >= REGISTER_ACCOUNT_THRESHOLD


def login_locked(conn, username: str) -> bool:
    """ログインのロック。数えるのは「署名は正しいのにパスワードが違う」失敗だけ。"""
    row = conn.execute(
        """SELECT count(*) AS n FROM audit_logs
           WHERE username = %s AND action = 'login' AND result = 'failed' AND target = 'bad_password'
             AND at > now() - %s""",
        (username, LOCKOUT_WINDOW),
    ).fetchone()
    return row["n"] >= LOCKOUT_THRESHOLD


def check_password(conn, username: str, password: str) -> dict:
    user = conn.execute(
        "SELECT id, password_hash FROM users WHERE username = %s", (username,)
    ).fetchone()
    # ユーザーがいない場合もパスワード違いの場合も同じエラーにする（存在確認をさせない）
    if user is None or not verify_password(password, user["password_hash"]):
        raise AUTH_FAILED
    return user


def password_required(network: str) -> bool:
    """リスクベース認証：社内なら端末の鍵だけ、社外なら鍵＋パスワード。"""
    return network != OFFICE


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/devices", status_code=201)
def register_device(req: DeviceRegisterRequest, request: Request):
    """端末の公開鍵を登録する。本人確認のためパスワードが必要。
    登録しただけではログインできない（承認待ち）。管理者か、本人の承認済みの別端末で承認して初めて使える。
    パスワードを盗まれても、攻撃者の端末を勝手に登録して入ることはできない。"""
    ip, network = network_of(request)
    try:
        parse_public_key(req.public_key)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    with connect_db1() as conn:
        if register_locked(conn, req.username, ip):
            audit(ip=ip, network=network, username=req.username, action="device.register",
                  target="locked", result="denied")
            raise AUTH_LOCKED
        try:
            user = check_password(conn, req.username, req.password)
        except HTTPException:
            audit(ip=ip, network=network, username=req.username, action="device.register",
                  target="bad_password", result="failed")
            raise
        exists = conn.execute(
            "SELECT 1 FROM devices WHERE user_id = %s AND name = %s", (user["id"], req.device_name)
        ).fetchone()
        if exists:
            raise HTTPException(status_code=409, detail="device name already registered")
        device = conn.execute(
            "INSERT INTO devices (user_id, name, public_key) VALUES (%s, %s, %s) RETURNING id",
            (user["id"], req.device_name, req.public_key),
        ).fetchone()
    audit(ip=ip, network=network, username=req.username, device_id=device["id"],
          action="device.register", target=f"{req.device_name} (pending)", result="allowed")
    return {"device_id": device["id"], "status": "pending"}


@app.post("/auth/challenge")
def create_challenge(req: ChallengeRequest, request: Request):
    """ログイン1段目：使い捨てのランダム値（nonce）を発行する。"""
    ip, network = network_of(request)
    with connect_db1() as conn:
        if login_locked(conn, req.username):
            raise AUTH_LOCKED
        device = conn.execute(
            """SELECT d.id, d.approved_at FROM devices d JOIN users u ON u.id = d.user_id
               WHERE u.username = %s AND d.id = %s AND d.revoked_at IS NULL""",
            (req.username, req.device_id),
        ).fetchone()
        if device is None:
            raise AUTH_FAILED
        if device["approved_at"] is None:
            # 承認待ちの端末。理由は返さず（AUTH_FAILED）、監査ログにだけ残す
            audit(ip=ip, network=network, username=req.username, device_id=device["id"],
                  action="login", target="device_pending", result="denied")
            raise AUTH_FAILED
        challenge_id = secrets.token_urlsafe(16)
        nonce = secrets.token_urlsafe(32)
        conn.execute(
            "INSERT INTO challenges (id, device_id, nonce, expires_at) VALUES (%s, %s, %s, %s)",
            (challenge_id, device["id"], nonce, datetime.now(timezone.utc) + CHALLENGE_TTL),
        )
    return {
        "challenge_id": challenge_id,
        "nonce": nonce,
        "network": network,
        "password_required": password_required(network),
    }


@app.post("/auth/verify")
def verify_challenge(req: VerifyRequest, request: Request):
    """ログイン2段目：端末の署名（＋社外ならパスワード）を検証してトークンを出す。
    ネットワークはこの時点で改めて判定する（challengeを社内で取って社外でverify、を防ぐ）。"""
    ip, network = network_of(request)
    with connect_db1() as conn:
        # 期限内・未使用のチャレンジを「使用済み」にしながら取り出す（同時に2回使われても1回しか通らない）
        ch = conn.execute(
            """UPDATE challenges c SET used_at = now()
               FROM devices d JOIN users u ON u.id = d.user_id
               WHERE c.id = %s AND c.device_id = d.id
                 AND c.used_at IS NULL AND c.expires_at > now()
                 AND d.revoked_at IS NULL AND d.approved_at IS NOT NULL
               RETURNING c.id, c.nonce, d.id AS device_id, d.public_key,
                         u.id AS user_id, u.username""",
            (req.challenge_id,),
        ).fetchone()
        conn.commit()  # 以降で失敗しても「使用済み」は取り消さない（総当たり・使い回し対策）

        def fail(reason: str):
            audit(ip=ip, network=network, action="login", target=reason, result="failed",
                  username=ch["username"] if ch else None,
                  device_id=ch["device_id"] if ch else None)
            raise AUTH_FAILED

        if ch is None:
            fail("invalid_challenge")
        if login_locked(conn, ch["username"]):
            audit(ip=ip, network=network, action="login", target="locked", result="denied",
                  username=ch["username"], device_id=ch["device_id"])
            raise AUTH_LOCKED
        if not verify_signature(ch["public_key"], challenge_message(ch["id"], ch["nonce"]), req.signature):
            fail("bad_signature")
        password_verified = False
        if password_required(network):
            if req.password is None:
                fail("password_missing")
            try:
                check_password(conn, ch["username"], req.password)
            except HTTPException:
                fail("bad_password")
            password_verified = True

        token = new_token()
        expires_at = datetime.now(timezone.utc) + TOKEN_TTL
        conn.execute(
            """INSERT INTO sessions (token, user_id, device_id, password_verified, expires_at)
               VALUES (%s, %s, %s, %s, %s)""",
            (token, ch["user_id"], ch["device_id"], password_verified, expires_at),
        )
    audit(ip=ip, network=network, username=ch["username"], device_id=ch["device_id"],
          action="login", target="key+password" if password_verified else "key_only",
          result="allowed")
    return {"token": token, "expires_at": expires_at.isoformat(), "network": network}


# リクエストごとの「端末の証明」（X-Device-Proof: <UNIX時刻>:<使い捨てID>:<署名>）。
# トークンは持っている人なら誰でも使える（Bearer）ので、それだけだと盗まれたら期限まで使われてしまう。
# 毎回「その端末の秘密鍵」で署名させることで、トークンだけ盗んでも使えないようにする（DPoP と同じ考え方）
PROOF_WINDOW = int(os.environ.get("PROOF_WINDOW_SECONDS", "120"))   # 端末とサーバーの時計のずれの許容
JTI_PATTERN = re.compile(r"[0-9a-f]{32}")


def check_proof(conn, request: Request, token: str, public_key: str) -> str | None:
    """問題なければ None、だめなら理由を返す。"""
    parts = request.headers.get("x-device-proof", "").split(":")
    if len(parts) != 3:
        return "proof_missing"
    ts, jti, signature = parts
    if not ts.isdigit() or abs(time.time() - int(ts)) > PROOF_WINDOW:
        return "proof_expired"
    if not JTI_PATTERN.fullmatch(jti):
        return "proof_malformed"
    # 署名の対象は、端末が実際に送ったパス（nginx はそのまま中継する）
    path = request.scope["raw_path"].decode("latin-1")
    if request.scope["query_string"]:
        path += "?" + request.scope["query_string"].decode("latin-1")
    if not verify_signature(public_key, proof_message(request.method, path, ts, jti, token), signature):
        return "bad_proof"
    # 同じ証明は1回しか使えない（盗聴した通信をそのまま再送されても通らない）
    used = conn.execute(
        "INSERT INTO request_proofs (jti, expires_at) VALUES (%s, now() + %s) ON CONFLICT DO NOTHING",
        (jti, timedelta(seconds=PROOF_WINDOW * 2)),
    ).rowcount
    if not used:
        return "proof_replayed"
    if secrets.randbelow(100) == 0:   # ときどき期限切れの記録を掃除する
        conn.execute("DELETE FROM request_proofs WHERE expires_at < now()")
    return None


def current_user(request: Request, authorization: str = Header(default="")) -> dict:
    """毎リクエストでトークン・端末・ネットワークを検証する（ゼロトラスト）。
    ・トークンを発行した端末が失効していたら無効
    ・社内で鍵だけでログインしたトークンを社外で使おうとしたら、パスワード付きで再ログインを求める
    ・権限とネットワークはログイン時ではなく、毎回その時点の値を使う
    ・毎回、トークンを発行した端末の鍵での署名（端末の証明）を求める"""
    ip, network = network_of(request)
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise HTTPException(status_code=401, detail="missing bearer token")
    with connect_db1() as conn:
        user = conn.execute(
            """SELECT u.id, u.username, s.device_id, s.password_verified, d.public_key FROM sessions s
               JOIN users u ON u.id = s.user_id
               JOIN devices d ON d.id = s.device_id
               WHERE s.token = %s AND s.expires_at > now()
                 AND d.revoked_at IS NULL AND d.approved_at IS NOT NULL""",
            (token,),
        ).fetchone()
        if user is None:
            raise HTTPException(status_code=401, detail="invalid or expired token")
        problem = check_proof(conn, request, token, user.pop("public_key"))
        if problem:
            audit(ip=ip, network=network, username=user["username"], device_id=user["device_id"],
                  action="session.use", target=problem, result="denied")
            raise HTTPException(status_code=401, detail=f"device proof rejected ({problem})")
        roles = conn.execute(
            "SELECT role FROM user_roles WHERE user_id = %s", (user["id"],)
        ).fetchall()
    if network == OUTSIDE and not user["password_verified"]:
        audit(ip=ip, network=network, username=user["username"], device_id=user["device_id"],
              action="session.use", target="key_only_token_outside", result="denied")
        raise HTTPException(status_code=401, detail="re-login with password required outside the office")
    user["roles"] = sorted(r["role"] for r in roles)
    user["ip"] = ip
    user["network"] = network
    return user


def log(user: dict, action: str, result: str, target: str | None = None) -> None:
    audit(ip=user["ip"], network=user["network"], username=user["username"],
          device_id=user["device_id"], action=action, target=target, result=result)


def can_edit_db2(user: dict) -> bool:
    """DB2を編集（文字のまま取得も含む）できるのは、db2_editor 権限あり＋社内のときだけ。"""
    return "db2_editor" in user["roles"] and user["network"] == OFFICE


def active_permits(user: dict) -> list[dict]:
    """このユーザー・この端末で、いま有効な編集許可（承認済み・期限内）。
    db2_editor 権限を外されていたら、承認済みでも無効。"""
    if "db2_editor" not in user["roles"]:
        return []
    with connect_db1() as conn:
        return conn.execute(
            """SELECT id AS request_id, doc_id, expires_at FROM edit_requests
               WHERE requester_id = %s AND device_id = %s
                 AND status = 'approved' AND expires_at > now()
               ORDER BY expires_at DESC""",
            (user["id"], user["device_id"]),
        ).fetchall()


@app.get("/me")
def me(user: dict = Depends(current_user)):
    return {
        "username": user["username"],
        "device_id": user["device_id"],
        "roles": user["roles"],
        "ip": user["ip"],
        "network": user["network"],
        "db2": "read_write" if can_edit_db2(user) else "view_as_image",
        "permits": active_permits(user),
    }


# ---------------------------------------------------------------- 権限管理（管理者のみ）

def require_admin(user: dict = Depends(current_user)) -> dict:
    if "admin" not in user["roles"]:
        log(user, "admin.access", "denied")
        raise HTTPException(status_code=403, detail="admin role required")
    return user


# ---------------------------------------------------------------- 端末の管理（承認・失効）

DEVICE_COLUMNS = """d.id, u.username, d.name, d.created_at, d.approved_at, d.approved_by, d.revoked_at,
    CASE WHEN d.revoked_at IS NOT NULL THEN 'revoked'
         WHEN d.approved_at IS NULL THEN 'pending' ELSE 'active' END AS status"""


@app.get("/devices")
def list_my_devices(user: dict = Depends(current_user)):
    """自分の端末の一覧。身に覚えのない承認待ちがあれば、パスワードが漏れているかもしれない。"""
    with connect_db1() as conn:
        rows = conn.execute(
            f"SELECT {DEVICE_COLUMNS} FROM devices d JOIN users u ON u.id = d.user_id "
            "WHERE d.user_id = %s ORDER BY d.id",
            (user["id"],),
        ).fetchall()
    for r in rows:
        r["current"] = r["id"] == user["device_id"]
    return rows


@app.get("/admin/devices")
def list_all_devices(pending_only: bool = False, admin: dict = Depends(require_admin)):
    where = "WHERE d.approved_at IS NULL AND d.revoked_at IS NULL" if pending_only else ""
    with connect_db1() as conn:
        return conn.execute(
            f"SELECT {DEVICE_COLUMNS} FROM devices d JOIN users u ON u.id = d.user_id {where} ORDER BY d.id"
        ).fetchall()


def device_for_change(device_id: int, user: dict, action: str) -> dict:
    """端末を承認・失効できるのは、その端末の持ち主（承認済みの別端末でログイン中）か管理者だけ。"""
    with connect_db1() as conn:
        dev = conn.execute(
            "SELECT id, user_id, name, approved_at, revoked_at FROM devices WHERE id = %s",
            (device_id,),
        ).fetchone()
    if dev is None:
        raise HTTPException(status_code=404, detail="device not found")
    if dev["user_id"] != user["id"] and "admin" not in user["roles"]:
        log(user, action, "denied", f"device:{device_id}")
        raise HTTPException(status_code=403, detail="only the owner or an admin can do this")
    return dev


@app.post("/devices/{device_id}/approve")
def approve_device(device_id: int, user: dict = Depends(current_user)):
    dev = device_for_change(device_id, user, "device.approve")
    if dev["revoked_at"] is not None or dev["approved_at"] is not None:
        raise HTTPException(status_code=409, detail="device is not pending")
    with connect_db1() as conn:
        conn.execute(
            "UPDATE devices SET approved_at = now(), approved_by = %s WHERE id = %s AND approved_at IS NULL",
            (user["username"], device_id),
        )
    log(user, "device.approve", "allowed", f"device:{device_id} {dev['name']}")
    return {"device_id": device_id, "status": "active"}


@app.post("/devices/{device_id}/revoke")
def revoke_device(device_id: int, user: dict = Depends(current_user)):
    """端末を失効させる（紛失・身に覚えのない登録など）。その端末のトークンもすぐ使えなくなる。"""
    dev = device_for_change(device_id, user, "device.revoke")
    if dev["revoked_at"] is not None:
        raise HTTPException(status_code=409, detail="device is already revoked")
    with connect_db1() as conn:
        conn.execute("UPDATE devices SET revoked_at = now() WHERE id = %s", (device_id,))
    log(user, "device.revoke", "allowed", f"device:{device_id} {dev['name']}")
    return {"device_id": device_id, "status": "revoked"}


@app.get("/admin/users")
def list_users(admin: dict = Depends(require_admin)):
    with connect_db1() as conn:
        return conn.execute(
            """SELECT u.username, COALESCE(array_agg(r.role ORDER BY r.role)
                        FILTER (WHERE r.role IS NOT NULL), '{}') AS roles
               FROM users u LEFT JOIN user_roles r ON r.user_id = u.id
               GROUP BY u.id ORDER BY u.id"""
        ).fetchall()


@app.put("/admin/users/{username}/roles/{role}")
def grant_role(username: str, role: str, admin: dict = Depends(require_admin)):
    if role not in ROLES:
        raise HTTPException(status_code=400, detail=f"unknown role (choose from {sorted(ROLES)})")
    if username == admin["username"]:
        # 職務分掌：自分で自分に権限を足せると、申請・承認の仕組みを迂回できてしまう
        log(admin, "role.grant", "denied", f"{username}:{role} (self)")
        raise HTTPException(status_code=403, detail="cannot grant roles to yourself; ask another admin")
    with connect_db1() as conn:
        target = conn.execute("SELECT id FROM users WHERE username = %s", (username,)).fetchone()
        if target is None:
            raise HTTPException(status_code=404, detail="user not found")
        conn.execute(
            """INSERT INTO user_roles (user_id, role, granted_by) VALUES (%s, %s, %s)
               ON CONFLICT DO NOTHING""",
            (target["id"], role, admin["username"]),
        )
    log(admin, "role.grant", "allowed", f"{username}:{role}")
    return {"username": username, "granted": role}


@app.delete("/admin/users/{username}/roles/{role}")
def revoke_role(username: str, role: str, admin: dict = Depends(require_admin)):
    if username == admin["username"] and role == "admin":
        # 自分の管理者権限を外すと、誰も管理できなくなる恐れがあるので禁止
        raise HTTPException(status_code=400, detail="cannot revoke your own admin role")
    closed = 0
    with connect_db1() as conn:
        deleted = conn.execute(
            """DELETE FROM user_roles r USING users u
               WHERE r.user_id = u.id AND u.username = %s AND r.role = %s""",
            (username, role),
        ).rowcount
        if not deleted:
            raise HTTPException(status_code=404, detail="role not assigned")
        if role == "db2_editor":
            # 編集権限を外したら、出ている許可と承認待ちの申請も閉じる。
            # そうしないと、あとで権限を付け直したときに古い許可が期限内なら復活してしまう
            closed = conn.execute(
                """UPDATE edit_requests r
                   SET status = CASE WHEN r.status = 'pending' THEN 'rejected' ELSE 'revoked' END,
                       decided_by = %s, decided_at = now(), comment = 'db2_editor role revoked'
                   FROM users u
                   WHERE r.requester_id = u.id AND u.username = %s
                     AND (r.status = 'pending' OR (r.status = 'approved' AND r.expires_at > now()))""",
                (admin["username"], username),
            ).rowcount
    log(admin, "role.revoke", "allowed", f"{username}:{role}" + (f" (closed {closed} requests)" if closed else ""))
    return {"username": username, "revoked": role, "closed_requests": closed}


# ---------------------------------------------------------------- DB1（一般業務）

@app.get("/db1/notes")
def list_notes(user: dict = Depends(current_user)):
    with connect_db1() as conn:
        return conn.execute(
            """SELECT n.id, n.title, n.body, u.username AS created_by, n.created_at
               FROM notes n JOIN users u ON u.id = n.created_by ORDER BY n.id"""
        ).fetchall()


@app.post("/db1/notes", status_code=201)
def create_note(note: NoteIn, user: dict = Depends(current_user)):
    with connect_db1() as conn:
        return conn.execute(
            "INSERT INTO notes (title, body, created_by) VALUES (%s, %s, %s) RETURNING id, title, body",
            (note.title, note.body, user["id"]),
        ).fetchone()


# ---------------------------------------------------------------- DB2（機密）

def png_response(data: bytes) -> Response:
    # 途中のキャッシュやブラウザに残さない
    return Response(content=data, media_type="image/png", headers={"Cache-Control": "no-store"})


@app.get("/db2/docs")
def view_doc_list(user: dict = Depends(current_user)):
    """機密文書の一覧を画像で返す（タイトルも機密扱い）。"""
    with connect_db2_reader() as conn:
        docs = conn.execute("SELECT id, title FROM confidential_docs ORDER BY id").fetchall()
    log(user, "db2.list", "allowed")
    lines = [f"#{d['id']}  {d['title']}" for d in docs] or ["（文書はまだありません）"]
    return png_response(render_png("機密文書一覧", lines, user["username"]))


@app.get("/db2/docs/{doc_id}")
def view_doc(doc_id: int, user: dict = Depends(current_user)):
    """機密文書1件を画像で返す。誰でも（権限・ネットワークに関係なく）閲覧は可能。"""
    with connect_db2_reader() as conn:
        doc = conn.execute(
            "SELECT id, title, body, updated_by, updated_at FROM confidential_docs WHERE id = %s",
            (doc_id,),
        ).fetchone()
    if doc is None:
        raise HTTPException(status_code=404, detail="not found")
    log(user, "db2.view", "allowed", f"doc:{doc_id}")
    lines = [doc["body"], "", f"最終更新: {doc['updated_by']}  {doc['updated_at']:%Y-%m-%d %H:%M}"]
    return png_response(render_png(f"#{doc['id']} {doc['title']}", lines, user["username"]))


def require_db2_editor(user: dict = Depends(current_user)) -> dict:
    """文書の新規作成用。社内の db2_editor だけ（申請による許可は文書単位なので、新規作成には使えない）。"""
    if not can_edit_db2(user):
        log(user, "db2.edit_access", "denied", "create")
        if "db2_editor" in user["roles"]:
            raise HTTPException(status_code=403, detail="creating DB2 documents is only allowed inside the office")
        raise HTTPException(status_code=403, detail="db2_editor role required")
    return user


def edit_access(user: dict, doc_id: int) -> str:
    """文書を編集（文字で取得も含む）してよいか判定し、許可の根拠を返す。
    ・社内の db2_editor → "office"
    ・社外の db2_editor で、この文書・この端末の承認済み申請が期限内 → "request:<id>"
    それ以外は 403。"""
    if can_edit_db2(user):
        return "office"
    if "db2_editor" not in user["roles"]:
        log(user, "db2.edit_access", "denied", f"doc:{doc_id}")
        raise HTTPException(status_code=403, detail="db2_editor role required")
    for p in active_permits(user):
        if p["doc_id"] == doc_id:
            return f"request:{p['request_id']}"
    log(user, "db2.edit_access", "denied", f"doc:{doc_id}")
    raise HTTPException(status_code=403, detail="editing DB2 from outside the office requires an approved request")


@app.get("/db2/docs/{doc_id}/raw")
def get_doc_raw(doc_id: int, user: dict = Depends(current_user)):
    """編集用に文字のまま返す。社内の db2_editor か、承認済みの申請があるときだけ。"""
    via = edit_access(user, doc_id)
    with connect_db2_reader(fresh=True) as conn:  # 編集の元になるので、複製ではなくプライマリの最新を読む
        doc = conn.execute(
            "SELECT id, title, body, updated_by, updated_at FROM confidential_docs WHERE id = %s",
            (doc_id,),
        ).fetchone()
    if doc is None:
        raise HTTPException(status_code=404, detail="not found")
    log(user, "db2.raw", "allowed", f"doc:{doc_id} via {via}")
    return doc


@app.post("/db2/docs", status_code=201)
def create_doc(doc: DocIn, user: dict = Depends(require_db2_editor)):
    with connect_db2_writer() as conn:
        row = conn.execute(
            "INSERT INTO confidential_docs (title, body, updated_by) VALUES (%s, %s, %s) RETURNING id",
            (doc.title, doc.body, user["username"]),
        ).fetchone()
    log(user, "db2.create", "allowed", f"doc:{row['id']}")
    return {"id": row["id"]}


@app.put("/db2/docs/{doc_id}")
def update_doc(doc_id: int, doc: DocIn, user: dict = Depends(current_user)):
    via = edit_access(user, doc_id)
    with connect_db2_writer() as conn:
        updated = conn.execute(
            """UPDATE confidential_docs SET title = %s, body = %s, updated_by = %s, updated_at = now()
               WHERE id = %s""",
            (doc.title, doc.body, user["username"], doc_id),
        ).rowcount
    if not updated:
        raise HTTPException(status_code=404, detail="not found")
    log(user, "db2.update", "allowed", f"doc:{doc_id} via {via}")
    return {"id": doc_id}


# ---------------------------------------------------------------- 社外からの編集申請（JITアクセス）

# 承認済みでも期限が過ぎたものは "expired" として見せる
REQUEST_COLUMNS = """
    r.id, u.username AS requester, d.name AS device, r.doc_id, r.reason,
    CASE WHEN r.status = 'approved' AND r.expires_at <= now() THEN 'expired' ELSE r.status END AS status,
    r.created_at, r.decided_by, r.decided_at, r.comment, r.expires_at
"""
REQUEST_FROM = "FROM edit_requests r JOIN users u ON u.id = r.requester_id JOIN devices d ON d.id = r.device_id"


@app.post("/db2/requests", status_code=201)
def create_edit_request(req: EditRequestIn, user: dict = Depends(current_user)):
    """社外にいる db2_editor が、文書の編集許可を申請する。"""
    if "db2_editor" not in user["roles"]:
        log(user, "request.create", "denied", f"doc:{req.doc_id}")
        raise HTTPException(status_code=403, detail="db2_editor role required")
    if user["network"] == OFFICE:
        raise HTTPException(status_code=400, detail="no request needed inside the office")
    with connect_db2_reader() as conn:
        if conn.execute("SELECT 1 FROM confidential_docs WHERE id = %s", (req.doc_id,)).fetchone() is None:
            raise HTTPException(status_code=404, detail="document not found")
    with connect_db1() as conn:
        dup = conn.execute(
            """SELECT id FROM edit_requests
               WHERE requester_id = %s AND device_id = %s AND doc_id = %s
                 AND (status = 'pending' OR (status = 'approved' AND expires_at > now()))""",
            (user["id"], user["device_id"], req.doc_id),
        ).fetchone()
        if dup:
            raise HTTPException(status_code=409, detail=f"request #{dup['id']} is already pending or active")
        row = conn.execute(
            """INSERT INTO edit_requests (requester_id, device_id, doc_id, reason)
               VALUES (%s, %s, %s, %s) RETURNING id""",
            (user["id"], user["device_id"], req.doc_id, req.reason),
        ).fetchone()
    log(user, "request.create", "allowed", f"request:{row['id']} doc:{req.doc_id}")
    return {"request_id": row["id"], "status": "pending"}


@app.get("/db2/requests")
def list_my_requests(user: dict = Depends(current_user)):
    with connect_db1() as conn:
        return conn.execute(
            f"SELECT {REQUEST_COLUMNS} {REQUEST_FROM} WHERE r.requester_id = %s ORDER BY r.id DESC LIMIT 50",
            (user["id"],),
        ).fetchall()


@app.get("/admin/requests")
def list_all_requests(admin: dict = Depends(require_admin)):
    with connect_db1() as conn:
        return conn.execute(
            f"SELECT {REQUEST_COLUMNS} {REQUEST_FROM} ORDER BY r.id DESC LIMIT 100"
        ).fetchall()


def decide(request_id: int, admin: dict, *, from_status: str, to_status: str, action: str,
           comment: str | None, set_expiry: bool = False) -> dict:
    """申請の状態を変える（承認・却下・取り消しの共通処理）。"""
    with connect_db1() as conn:
        # FOR UPDATE：同じ申請を2人の管理者が同時に処理しても、片方しか通らない
        row = conn.execute(
            """SELECT id, requester_id, status, expires_at FROM edit_requests WHERE id = %s FOR UPDATE""",
            (request_id,),
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="request not found")
        if row["requester_id"] == admin["id"]:
            # 職務分掌：自分の申請を自分で承認・却下・取り消しはできない
            conn.rollback()
            log(admin, action, "denied", f"request:{request_id} (own request)")
            raise HTTPException(status_code=403, detail="you cannot decide your own request")
        if row["status"] == "approved" and row["expires_at"] <= datetime.now(timezone.utc):
            raise HTTPException(status_code=409, detail="request has already expired")
        if row["status"] != from_status:
            raise HTTPException(status_code=409, detail=f"request is {row['status']}, not {from_status}")
        expires_at = datetime.now(timezone.utc) + PERMIT_TTL if set_expiry else row["expires_at"]
        conn.execute(
            """UPDATE edit_requests
               SET status = %s, decided_by = %s, decided_at = now(), comment = %s, expires_at = %s
               WHERE id = %s""",
            (to_status, admin["username"], comment, expires_at, request_id),
        )
    log(admin, action, "allowed", f"request:{request_id}")
    return {"request_id": request_id, "status": to_status, "expires_at": expires_at}


@app.post("/admin/requests/{request_id}/approve")
def approve_request(request_id: int, body: DecisionIn, admin: dict = Depends(require_admin)):
    return decide(request_id, admin, from_status="pending", to_status="approved",
                  action="request.approve", comment=body.comment, set_expiry=True)


@app.post("/admin/requests/{request_id}/reject")
def reject_request(request_id: int, body: DecisionIn, admin: dict = Depends(require_admin)):
    return decide(request_id, admin, from_status="pending", to_status="rejected",
                  action="request.reject", comment=body.comment)


@app.post("/admin/requests/{request_id}/revoke")
def revoke_request(request_id: int, body: DecisionIn, admin: dict = Depends(require_admin)):
    """承認済みの許可を期限前に取り消す。"""
    return decide(request_id, admin, from_status="approved", to_status="revoked",
                  action="request.revoke", comment=body.comment)


# ---------------------------------------------------------------- 監査ログの閲覧（管理者のみ）

@app.get("/admin/audit-logs")
def list_audit_logs(limit: int = Query(default=100, ge=1, le=1000), admin: dict = Depends(require_admin)):
    with connect_db1() as conn:
        return conn.execute(
            """SELECT id, at, username, device_id, ip, network, action, target, result
               FROM audit_logs ORDER BY id DESC LIMIT %s""",
            (limit,),
        ).fetchall()
