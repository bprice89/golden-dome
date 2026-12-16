"""endpoint slot: osquery scheduled-query result -> Finding. Lab osquery/Wazuh-agent; Acme SentinelOne.
The host is a laptop, so a laptop running the agent and doing something bad shows up here."""
import hashlib
import json

from gd.connectors.adapters._common import epoch_to_dt
from gd.ocsf import Finding


def to_finding(r: dict) -> Finding:
    cols = r.get("columns") or {}
    # Differential logging can emit several changed rows in one run sharing host/name/unixTime; the row
    # contents are what differ, so fold them into the uid or the second finding is dropped on ON CONFLICT.
    row = hashlib.sha1(json.dumps(cols, sort_keys=True).encode()).hexdigest()[:8]
    return Finding(
        uid=f"osquery:{r.get('hostIdentifier')}:{r.get('name')}:{r.get('unixTime')}:{row}",
        time=epoch_to_dt(r.get("unixTime"), "s"),
        severity_id=3,  # osquery results carry no severity; a watched-pack hit is medium by default
        title=r.get("name", "osquery result"),
        rule_uid=r.get("name", "osquery"),
        observer="osquery",
        host=r.get("hostIdentifier") or None,
        user=cols.get("username") or None,
        message=f"{r.get('action')} {cols}",
    )
