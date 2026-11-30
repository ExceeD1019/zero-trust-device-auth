#!/bin/bash
# バックアップの復元テスト。「戻せることを確かめていないバックアップは、バックアップではない」
#   docker compose run --rm -T ops restore-test.sh db1 < backup-keys/backup.key
# 保管庫から最新のバックアップを取り出し、秘密鍵で復号して、このコンテナの中だけで動かす使い捨ての
# PostgreSQL に復元し、中身を確かめる。本物の DB には一切触らない
# 復号用の秘密鍵は標準入力で渡す（コンテナにはマウントしない。終わったら一時ファイルごと消える）
. /ops/common.sh
db=${1:-db1}
work=$(mktemp -d); trap 'pg_ctl -D "$work/pg" stop -m fast >/dev/null 2>&1; rm -rf "$work"' EXIT
(umask 077; cat > "$work/key")
grep -q '^AGE-SECRET-KEY-' "$work/key" || { echo "復号用の秘密鍵を標準入力で渡してください（< backup-keys/backup.key）"; exit 1; }
name=$(vault "$VAULT/backups" | grep -o "\"$db-[0-9TZ]*\.dump\.age\"" | tail -n1 | tr -d '"')
[ -n "$name" ] || { echo "$db のバックアップがまだありません"; exit 1; }
log "restore test: $name"

vault "$VAULT/backups/$name" -o "$work/b.age"
age -d -i "$work/key" -o "$work/b.dump" "$work/b.age"
rm -f "$work/key"
initdb -D "$work/pg" -U restore --auth=trust --no-locale -E UTF8 >/dev/null 2>&1
pg_ctl -D "$work/pg" -o "-c listen_addresses='' -k $work" -w start >/dev/null
q() { psql -h "$work" -U restore -d check -tA -c "$1"; }
createdb -h "$work" -U restore check
pg_restore -h "$work" -U restore -d check --no-owner --no-acl --exit-on-error "$work/b.dump"

if [ "$db" = db1 ]; then
  echo "  users=$(q 'SELECT count(*) FROM users') devices=$(q 'SELECT count(*) FROM devices') audit_logs=$(q 'SELECT count(*) FROM audit_logs')"
  problems=$(q 'SELECT count(*) FROM audit_verify()')
  echo "  復元した監査ログのハッシュチェーン: $([ "$problems" = 0 ] && echo 'OK' || echo "NG ($problems)")"
  [ "$problems" = 0 ]
else
  echo "  documents=$(q 'SELECT count(*) FROM confidential_docs')"
fi
log "restore test OK"
