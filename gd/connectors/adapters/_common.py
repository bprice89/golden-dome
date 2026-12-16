"""Shared helpers for slot adapters: severity clamping, ATT&CK ids, timestamps. Keep adapters DRY."""
import re
from datetime import datetime, timezone

_TECH = re.compile(r"^T\d{4}(\.\d{3})?$")


def techniques(values) -> list[str]:
    """Keep only ATT&CK technique ids (T1610, T1110.003) from a tag list."""
    return [v for v in (values or []) if isinstance(v, str) and _TECH.match(v)]


def clamp_sev(n: int) -> int:
    return max(1, min(5, n))


def epoch_to_dt(value, unit: str) -> datetime | None:
    """unit 's' (osquery) or 'ms' (Keycloak) epoch -> aware UTC datetime. None/absent -> None, so a missing
    timestamp fails Finding validation loudly instead of silently dating the alert to 1970."""
    if value is None:
        return None
    secs = float(value) / (1000.0 if unit == "ms" else 1.0)
    return datetime.fromtimestamp(secs, tz=timezone.utc)
