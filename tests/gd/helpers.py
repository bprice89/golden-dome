from datetime import datetime, timedelta, timezone

from gd.ocsf import Finding

T0 = datetime(2026, 12, 4, 10, 0, tzinfo=timezone.utc)
_n = iter(range(10**6))


def finding(minutes: float = 0, **kw) -> Finding:
    base = dict(uid=f"u{next(_n)}", time=T0 + timedelta(minutes=minutes), severity_id=3, title="t",
                rule_uid="r", observer="gd-lab-vm")
    return Finding(**{**base, **kw})


def falco(container: str, minutes: float = 0, **kw) -> Finding:
    kw.setdefault("title", "shell in container")
    kw.setdefault("message", f"shell in {container}")
    return finding(minutes, container=container, **kw)


def case_of(conn, alert_id: int) -> int:
    return conn.execute("SELECT case_id FROM case_alerts WHERE alert_id = %s", (alert_id,)).fetchone()["case_id"]
