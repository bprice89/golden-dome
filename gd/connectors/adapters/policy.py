"""policy slot: policy-reporter webhook result -> Finding. Lab + Acme both Kyverno/policy-reporter.
Only failures (status=fail) become findings; passes are not alerts."""
from gd.connectors.adapters._common import clamp_sev
from gd.ocsf import Finding

_SEVERITY = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "": 3}


def to_finding(r: dict) -> Finding | None:
    if r.get("status") != "fail":
        return None
    res = r.get("resource") or {}
    where = f"{res.get('namespace', '?')}/{res.get('kind', '?')}/{res.get('name', '?')}"
    return Finding(
        uid=f"kyverno:{res.get('uid')}:{r.get('policy')}:{r.get('creationTimestamp')}",
        time=r.get("creationTimestamp"),
        severity_id=clamp_sev(_SEVERITY.get(str(r.get("severity", "")).lower(), 3)),
        title=r.get("message") or r.get("policy") or "policy violation",
        rule_uid=r.get("policy", "policy"),
        observer=r.get("source", "policy-reporter"),
        host=where,
        message=f"{r.get('message', '')} [{where}]",
    )
