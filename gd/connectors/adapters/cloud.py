"""cloud slot: AWS GuardDuty finding -> Finding. Lab + Acme both GuardDuty."""
from gd.connectors.adapters._common import clamp_sev
from gd.ocsf import Finding

# A few GuardDuty finding-type families -> ATT&CK technique (the payload carries no technique id).
_TECH = {"SSHBruteForce": "T1110", "RDPBruteForce": "T1110", "Exfiltration": "T1041",
         "CryptoCurrency": "T1496", "Backdoor": "T1071", "PrivilegeEscalation": "T1068"}


def _severity(n) -> int:
    try:
        f = float(n)
    except (TypeError, ValueError):
        return 3
    return 4 if f >= 7 else 3 if f >= 4 else 2  # GuardDuty High / Medium / Low


def _attacks(gd_type: str) -> list[str]:
    return [t for key, t in _TECH.items() if key in (gd_type or "")]


def to_finding(g: dict) -> Finding:
    svc = g.get("service") or {}
    remote = ((svc.get("action") or {}).get("networkConnectionAction") or {}).get("remoteIpDetails") or {}
    inst = ((g.get("resource") or {}).get("instanceDetails") or {})
    return Finding(
        uid=g.get("id") or g.get("arn", "guardduty"),
        time=g.get("updatedAt") or g.get("createdAt"),
        severity_id=clamp_sev(_severity(g.get("severity"))),
        title=g.get("title", g.get("type", "GuardDuty finding")),
        rule_uid=g.get("type", "guardduty"),
        attacks=_attacks(g.get("type", "")),
        observer="guardduty",
        src_ip=remote.get("ipAddressV4") or None,
        host=inst.get("instanceId") or None,
        message=g.get("description", ""),
    )
