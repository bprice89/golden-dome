"""Wazuh alert -> OCSF Detection Finding (class 2004), plus the entities a case groups on."""
import re
from datetime import datetime
from fnmatch import fnmatch
from typing import Literal

from pydantic import BaseModel

from gd.config import Settings

# Wazuh rule.level upper bound -> OCSF severity_id (1 Informational .. 5 Critical).
_SEVERITY = [(3, 1), (6, 2), (9, 3), (12, 4), (15, 5)]


class Finding(BaseModel):
    class_uid: Literal[2004] = 2004
    uid: str
    time: datetime
    severity_id: int
    title: str
    rule_uid: str
    attacks: list[str] = []
    observer: str             # agent that reported it
    src_ip: str | None = None
    dst_ip: str | None = None
    observer_ip: str | None = None
    container: str | None = None
    host: str | None = None   # machine whose own log file the alert came from
    user: str | None = None
    pid: int | None = None    # Falco host pid (proc.pid): only for kill_process checks
    vpid: int | None = None   # same process, pid inside its container
    message: str = ""         # untrusted log text, untruncated here


def _get(d: dict, path: str):
    for k in path.split("."):
        if not isinstance(d, dict):
            return None
        d = d.get(k)
    return d


# Lab boxes' own logs, tailed by the VM agent from a per-machine dir; the dir (host-controlled) names the asset.
_HOST_LOG = re.compile(r"^/var/log/gd-hosts/([a-z0-9][a-z0-9-]*)/[^/]+$")
_RECREATED = re.compile(r"^[0-9a-f]{12}_")  # docker renames the old container <id>_<name> during recreate


def _pid(fields: dict, name: str) -> int | None:
    """Falco proc.pid / proc.vpid, nested (as Wazuh stores it) or flat; anything but a positive int is None."""
    v = _get(fields, f"proc.{name}") if isinstance(fields, dict) else None
    if v is None and isinstance(fields, dict):
        v = fields.get(f"proc.{name}")
    if isinstance(v, bool):
        return None
    try:
        n = int(v)
    except (TypeError, ValueError):
        return None
    return n if n > 0 else None


def _container(v) -> str | None:
    """One name per machine; Falco's placeholders for 'no container' become None."""
    if not isinstance(v, str) or v in ("", "null", "host"):
        return None
    return _RECREATED.sub("", v, count=1)


def _host(location) -> str | None:
    m = _HOST_LOG.match(location) if isinstance(location, str) else None
    return m.group(1) if m else None


def _severity(level: int) -> int:
    return next(s for hi, s in _SEVERITY if level <= hi) if level <= 15 else 5


def wazuh_to_finding(doc_id: str, src: dict) -> Finding:
    data = src.get("data") or {}
    rule = src.get("rule") or {}
    message = (_get(data, "output") or _get(data, "alert.signature") or src.get("full_log") or "")
    return Finding(
        uid=doc_id,
        time=src["@timestamp"],
        severity_id=_severity(int(rule.get("level", 0))),
        title=rule.get("description", ""),
        rule_uid=str(rule.get("id", "")),
        attacks=list(_get(rule, "mitre.id") or []),
        observer=_get(src, "agent.name") or "",
        observer_ip=_get(src, "agent.ip"),
        src_ip=data.get("src_ip") or data.get("srcip") or _get(data, "transaction.client_ip"),  # WAF audit log
        dst_ip=data.get("dest_ip") or data.get("dstip"),
        container=_container(_get(data, "output_fields.container.name")),
        host=_host(src.get("location")),
        # Auth events only: Falco's user is almost always root and would glue every case together.
        user=data.get("dstuser") or data.get("srcuser"),
        pid=_pid(data.get("output_fields"), "pid"),
        vpid=_pid(data.get("output_fields"), "vpid"),
        message=str(message),
    )


def subject_entities(f: Finding, settings: Settings) -> list[tuple[str, str]]:
    """What the alert is about. Sensor agents and infra (Wazuh itself) are never subjects.
    A machine is one 'asset' whether Falco names its container or its own Wazuh agent reports it."""
    out: list[tuple[str, str]] = []
    if f.container and not any(fnmatch(f.container, g) for g in settings.infra_container_globs):
        out.append(("asset", f.container))
    elif f.container:
        return []  # alert about infra: nothing to group on
    if f.host:
        out.append(("asset", f.host))
    if f.observer and f.observer not in settings.sensor_agents:
        out.append(("asset", f.observer))
        if f.observer_ip and f.observer_ip != "127.0.0.1":
            out.append(("ip", f.observer_ip))
    for ip in (f.src_ip, f.dst_ip):
        if ip and ip not in settings.infra_ips:
            out.append(("ip", ip))
    if f.user:
        out.append(("user", f.user))
    return list(dict.fromkeys(out))
