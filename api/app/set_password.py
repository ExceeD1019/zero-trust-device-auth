"""パスワードの変更（サーバー上で実行する）。
使い方: docker compose exec api python -m app.set_password <username>
（新しいパスワードは画面に表示されない形で2回入力する）

パスワードが漏れた・人に見られたときに使う。変更すると、そのユーザーの発行済みトークンもすべて無効にする
（漏れたパスワードで取られたトークンが、期限まで使われ続けないように）。
"""
import getpass
import sys

from .audit import audit
from .db import connect_db1
from .security import hash_password

MIN_LENGTH = 12


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit("usage: python -m app.set_password <username>")
    username = sys.argv[1]
    password = getpass.getpass("new password: ")
    if len(password) < MIN_LENGTH:
        sys.exit(f"パスワードは {MIN_LENGTH} 文字以上にしてください")
    if getpass.getpass("new password (again): ") != password:
        sys.exit("2回の入力が一致しません")
    with connect_db1() as conn:
        user = conn.execute(
            "UPDATE users SET password_hash = %s WHERE username = %s RETURNING id",
            (hash_password(password), username),
        ).fetchone()
        if user is None:
            sys.exit(f"user not found: {username}")
        ended = conn.execute("DELETE FROM sessions WHERE user_id = %s", (user["id"],)).rowcount
    audit(ip="server-console", network="server", username=username, action="user.password_reset",
          target=f"sessions ended: {ended}", result="allowed")
    print(f"パスワードを変更しました: {username}（ログイン中のトークン {ended} 件を無効にしました）")


if __name__ == "__main__":
    main()
