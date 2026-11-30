-- 監査ログの改ざん防止
--   1. 追記専用：UPDATE / DELETE / TRUNCATE はトリガーで拒否する（DBの管理者が普通に操作しても消せない）
--   2. ハッシュチェーン：各行に「1つ前の行のハッシュ」を含めたハッシュを付ける。
--      トリガーを外して書き換え・削除しても、つじつまが合わなくなるので audit_verify() で検出できる
-- 新しくDBを作るときは init.sql の後に実行される。既存のDBに後から入れるときも、このファイルをそのまま流せばよい。

DROP TRIGGER IF EXISTS audit_logs_no_update ON audit_logs;
DROP TRIGGER IF EXISTS audit_logs_no_truncate ON audit_logs;
DROP TRIGGER IF EXISTS audit_logs_chain ON audit_logs;

ALTER TABLE audit_logs
    ADD COLUMN IF NOT EXISTS prev_hash TEXT,   -- 1つ前の行の hash（最初の行は 0 が64個）
    ADD COLUMN IF NOT EXISTS hash      TEXT;   -- この行の内容＋prev_hash の SHA-256

-- 1行分のハッシュ。時刻は UTC の固定書式にして、接続ごとのタイムゾーン設定で結果が変わらないようにする
CREATE OR REPLACE FUNCTION audit_hash(r audit_logs) RETURNS text
LANGUAGE sql STABLE AS $$
    SELECT encode(sha256(convert_to(jsonb_build_array(
        r.id, to_char(r.at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
        r.username, r.device_id, r.ip, r.network, r.action, r.target, r.result, r.prev_hash
    )::text, 'UTF8')), 'hex')
$$;

-- 既存の行にハッシュを付ける（後から導入したとき用。古い順につなぐ）
DO $$
DECLARE
    r    audit_logs;
    prev text;
BEGIN
    SELECT hash INTO prev FROM audit_logs WHERE hash IS NOT NULL ORDER BY id DESC LIMIT 1;
    prev := coalesce(prev, repeat('0', 64));
    FOR r IN SELECT * FROM audit_logs WHERE hash IS NULL ORDER BY id LOOP
        r.prev_hash := prev;
        r.hash := audit_hash(r);
        UPDATE audit_logs SET prev_hash = r.prev_hash, hash = r.hash WHERE id = r.id;
        prev := r.hash;
    END LOOP;
END $$;

ALTER TABLE audit_logs
    ALTER COLUMN prev_hash SET NOT NULL,
    ALTER COLUMN hash SET NOT NULL,
    ALTER COLUMN id DROP DEFAULT;   -- id はトリガーが順番どおりに振る

-- 追記のたびにチェーンをつなぐ。
-- 同時に書き込まれても順番が崩れないよう、ロックを取ってから id を振り、直前の行の hash を読む。
-- 時刻・id・ハッシュは呼び出し側が何を渡しても上書きする（過去の日時で書き込む、などを防ぐ）
CREATE OR REPLACE FUNCTION audit_logs_chain() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('audit_logs_chain'));
    NEW.id := nextval(pg_get_serial_sequence('audit_logs', 'id'));
    NEW.at := now();
    SELECT hash INTO NEW.prev_hash FROM audit_logs ORDER BY id DESC LIMIT 1;
    NEW.prev_hash := coalesce(NEW.prev_hash, repeat('0', 64));
    NEW.hash := audit_hash(NEW);
    RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION audit_logs_readonly() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_logs is append-only (% is not allowed)', TG_OP;
END $$;

CREATE TRIGGER audit_logs_chain BEFORE INSERT ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION audit_logs_chain();
CREATE TRIGGER audit_logs_no_update BEFORE UPDATE OR DELETE ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION audit_logs_readonly();
CREATE TRIGGER audit_logs_no_truncate BEFORE TRUNCATE ON audit_logs
    FOR EACH STATEMENT EXECUTE FUNCTION audit_logs_readonly();

-- チェーンの検査。問題のある行だけ返す（0行なら改ざんなし）
--   内容が書き換えられた行            … 保存されている hash と、計算し直した hash が違う
--   直前の行が削除・差し替えられた行  … prev_hash が、1つ前に残っている行の hash と違う
CREATE OR REPLACE FUNCTION audit_verify() RETURNS TABLE (id bigint, problem text)
LANGUAGE sql STABLE AS $$
    WITH c AS (
        SELECT l.id, l.hash, l.prev_hash, audit_hash(l) AS recomputed,
               coalesce(lag(l.hash) OVER (ORDER BY l.id), repeat('0', 64)) AS expected_prev
        FROM audit_logs l
    )
    SELECT c.id,
           CASE WHEN c.hash <> c.recomputed THEN 'row modified'
                ELSE 'chain broken (previous row deleted or replaced)' END
    FROM c
    WHERE c.hash <> c.recomputed OR c.prev_hash <> c.expected_prev
    ORDER BY c.id
$$;
