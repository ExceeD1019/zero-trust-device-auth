-- DB1（一般業務用）の初期化。コンテナ初回起動時に1回だけ実行される

CREATE TABLE users (
    id            SERIAL PRIMARY KEY,
    username      TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- アカウントに付与された権限
CREATE TABLE user_roles (
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role       TEXT NOT NULL CHECK (role IN ('admin', 'db2_editor')),
    granted_by TEXT NOT NULL,          -- 付与した管理者（初期管理者は 'bootstrap'）
    granted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, role)
);

-- 登録済みの端末（サーバーは公開鍵だけを持つ。秘密鍵は端末から出ない）
CREATE TABLE devices (
    id         SERIAL PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    public_key TEXT NOT NULL,          -- Ed25519公開鍵（PEM）
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at TIMESTAMPTZ,            -- 紛失時などに失効させる
    approved_at TIMESTAMPTZ,           -- NULL の間は承認待ち（ログインできない）
    approved_by TEXT,                  -- 承認した人（管理者か本人）
    UNIQUE (user_id, name)
);

-- ログイン時にサーバーが出す使い捨てのチャレンジ
CREATE TABLE challenges (
    id         TEXT PRIMARY KEY,
    device_id  INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    nonce      TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at    TIMESTAMPTZ             -- 一度使ったら再利用不可（リプレイ攻撃対策）
);

-- ログイン後に発行するトークン（期限つき・どの端末で発行したかを記録）
CREATE TABLE sessions (
    token             TEXT PRIMARY KEY,
    user_id           INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id         INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    password_verified BOOLEAN NOT NULL,  -- ログイン時にパスワードも確認したか
    expires_at        TIMESTAMPTZ NOT NULL
);

-- 使用済みの「端末の証明」（同じ証明の再送を防ぐ）。期限が過ぎたものは消してよい
CREATE TABLE request_proofs (
    jti        TEXT PRIMARY KEY,
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX request_proofs_expires ON request_proofs (expires_at);

-- 監査ログ（誰が・どこから・何をして・結果どうだったか）
CREATE TABLE audit_logs (
    id        BIGSERIAL PRIMARY KEY,
    at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    username  TEXT,
    device_id INTEGER,
    ip        TEXT NOT NULL,
    network   TEXT NOT NULL,           -- office / outside
    action    TEXT NOT NULL,
    target    TEXT,
    result    TEXT NOT NULL            -- allowed / denied / failed
);

-- 社外からDB2を編集するための申請（承認されると、その文書・その端末・期間限定で編集できる）
CREATE TABLE edit_requests (
    id           SERIAL PRIMARY KEY,
    requester_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id    INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,  -- 申請した端末でしか使えない
    doc_id       INTEGER NOT NULL,     -- DB2の文書ID（別DBなので外部キーは張れない）
    reason       TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'pending'
                 CHECK (status IN ('pending', 'approved', 'rejected', 'revoked')),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    decided_by   TEXT,
    decided_at   TIMESTAMPTZ,
    comment      TEXT,
    expires_at   TIMESTAMPTZ           -- 承認時に設定。過ぎたら自動的に無効
);

-- 一般業務データの例：業務メモ
CREATE TABLE notes (
    id         SERIAL PRIMARY KEY,
    title      TEXT NOT NULL,
    body       TEXT NOT NULL,
    created_by INTEGER NOT NULL REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
