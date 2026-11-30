"""パスワードのハッシュ化、トークン生成、端末の署名検証。"""
import base64
import hashlib
import hmac
import secrets

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

ITERATIONS = 600_000


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), ITERATIONS)
    return f"pbkdf2_sha256${ITERATIONS}${salt}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    _, iterations, salt, expected = stored.split("$")
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), int(iterations))
    # 比較にかかる時間から推測されないよう、定数時間で比較する
    return hmac.compare_digest(digest.hex(), expected)


def new_token() -> str:
    return secrets.token_urlsafe(32)


def parse_public_key(pem: str) -> Ed25519PublicKey:
    """PEM形式の公開鍵を読み込む。Ed25519以外は受け付けない。"""
    key = load_pem_public_key(pem.encode())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("only Ed25519 public keys are accepted")
    return key


def challenge_message(challenge_id: str, nonce: str) -> bytes:
    """端末が署名する内容。クライアントと同じ形式にする必要がある。"""
    return f"device-auth-v1|{challenge_id}|{nonce}".encode()


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def proof_message(method: str, path: str, ts: str, jti: str, token: str) -> bytes:
    """リクエストごとの「端末の証明」で端末が署名する内容（クライアントと同じ形式にする）。
    メソッド・パス・時刻・使い捨てID・トークンを1つにまとめて署名させるので、
    トークンだけを盗んでも、別のリクエストに付け替えても、同じものを再送しても通らない。"""
    return f"device-proof-v1|{method}|{path}|{ts}|{jti}|{token_hash(token)}".encode()


def verify_signature(public_key_pem: str, message: bytes, signature_b64: str) -> bool:
    try:
        parse_public_key(public_key_pem).verify(base64.b64decode(signature_b64), message)
        return True
    except (InvalidSignature, ValueError):
        return False
