"""ユーザー登録用コマンド（サーバー上で実行する）。
使い方: docker compose exec api python -m app.create_user <username> [--admin]
（パスワードは画面に表示されない形で入力する）

--admin を付けると管理者権限付きで作る。最初の管理者はAPIでは作れない（作れる人がまだいない）ので、
サーバーに直接入れる人がこのコマンドで作る。
"""
import getpass
import sys

from .db import connect_db1
from .security import hash_password


def main() -> None:
    args = sys.argv[1:]
    admin = "--admin" in args
    names = [a for a in args if a != "--admin"]
    if len(names) != 1:
        sys.exit("usage: python -m app.create_user <username> [--admin]")
    username = names[0]
    password = getpass.getpass("password: ")
    with connect_db1() as conn:
        user = conn.execute(
            "INSERT INTO users (username, password_hash) VALUES (%s, %s) RETURNING id",
            (username, hash_password(password)),
        ).fetchone()
        if admin:
            conn.execute(
                "INSERT INTO user_roles (user_id, role, granted_by) VALUES (%s, 'admin', 'bootstrap')",
                (user["id"],),
            )
    print(f"created user: {username}" + (" (admin)" if admin else ""))


if __name__ == "__main__":
    main()
