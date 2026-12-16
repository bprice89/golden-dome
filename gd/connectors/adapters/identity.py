"""identity slot: Keycloak event -> Finding. Lab Keycloak; Acme JumpCloud/Keycloak."""
from gd.connectors.adapters._common import epoch_to_dt
from gd.ocsf import Finding

_SEVERITY = {"LOGIN_ERROR": 2, "CODE_TO_TOKEN_ERROR": 2, "REFRESH_TOKEN_ERROR": 2}


def to_finding(e: dict) -> Finding:
    typ = e.get("type", "EVENT")
    details = e.get("details") or {}
    err = e.get("error")
    title = f"{typ}: {err}" if err else typ
    return Finding(
        uid=f"keycloak:{e.get('realmId')}:{e.get('time')}:{e.get('userId')}:{typ}:"
            f"{e.get('sessionId')}:{e.get('ipAddress')}",
        time=epoch_to_dt(e.get("time"), "ms"),
        severity_id=_SEVERITY.get(typ, 1),
        title=title,
        rule_uid=typ,
        observer="keycloak",
        src_ip=e.get("ipAddress") or None,
        user=details.get("username") or None,
        message=f"{title} realm={e.get('realmId')} client={e.get('clientId')} user={details.get('username')}",
    )
