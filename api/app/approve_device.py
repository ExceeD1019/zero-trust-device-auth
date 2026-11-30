"""端末の承認（サーバー上で実行する）。
使い方: docker compose exec api python -m app.approve_device <username> <device_name>

端末は承認制なので、まだ承認済みの端末を1台も持っていない人（最初の管理者など）は、
APIでは承認できない。そのときに、サーバーに直接入れる人がこのコマンドで承認する。
"""
import sys

from .audit import audit
from .db import connect_db1


def main() -> None:
    if len(sys.argv) != 3:
        sys.exit("usage: python -m app.approve_device <username> <device_name>")
    username, name = sys.argv[1:]
    with connect_db1() as conn:
        dev = conn.execute(
            """UPDATE devices d SET approved_at = now(), approved_by = 'server-console'
               FROM users u
               WHERE d.user_id = u.id AND u.username = %s AND d.name = %s
                 AND d.approved_at IS NULL AND d.revoked_at IS NULL
               RETURNING d.id""",
            (username, name),
        ).fetchone()
    if dev is None:
        sys.exit(f"no pending device '{name}' for user '{username}'")
    audit(ip="server-console", network="server", username=username, device_id=dev["id"],
          action="device.approve", target=f"device:{dev['id']} {name} (console)", result="allowed")
    print(f"approved: {username} / {name} (device_id={dev['id']})")


if __name__ == "__main__":
    main()
