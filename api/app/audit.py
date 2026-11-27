"""監査ログの記録。"""
from .db import connect_db1


def audit(
    *,
    ip: str,
    network: str,
    action: str,
    result: str,
    username: str | None = None,
    device_id: int | None = None,
    target: str | None = None,
) -> None:
    # 業務処理とは別の接続で書く（業務側がロールバックしても「拒否された」記録は残す）
    with connect_db1() as conn:
        conn.execute(
            """INSERT INTO audit_logs (username, device_id, ip, network, action, target, result)
               VALUES (%s, %s, %s, %s, %s, %s, %s)""",
            (username, device_id, ip, network, action, target, result),
        )
