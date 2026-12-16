"""runtime slot: Falco JSON event -> Finding. Lab source Falco; Acme paid Upwind (same OCSF out)."""
from gd.connectors.adapters._common import techniques
from gd.ocsf import Finding

# Falco priority -> OCSF severity_id (1 Informational .. 5 Critical).
_PRIORITY = {"emergency": 5, "alert": 5, "critical": 5, "error": 4, "warning": 3, "notice": 2,
             "informational": 1, "info": 1, "debug": 1}


def to_finding(ev: dict) -> Finding:
    of = ev.get("output_fields") or {}
    def pid(k):
        v = of.get(k)
        return int(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None
    return Finding(
        uid=f"falco:{of.get('evt.time')}:{ev.get('rule')}",
        time=ev.get("time"),
        severity_id=_PRIORITY.get(str(ev.get("priority", "")).lower(), 3),
        title=ev.get("rule", "falco event"),
        rule_uid=ev.get("rule", "falco"),
        attacks=techniques(ev.get("tags")),
        observer="falco",
        container=of.get("container.name") or None,
        host=ev.get("hostname") or None,
        pid=pid("proc.pid"),
        vpid=pid("proc.vpid"),
        message=ev.get("output", ""),
    )
