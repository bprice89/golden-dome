"""Pull Wazuh alerts from the indexer (read-only user)."""
import warnings
from datetime import datetime, timedelta, timezone
from typing import Iterator

import httpx

from gd.ocsf import Finding, wazuh_to_finding


def _iso(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


class WazuhConnector:
    name = "wazuh"

    def __init__(self, url: str, user: str, password: str, verify: bool = False, overlap_s: int = 120,
                 page: int = 500, transport: httpx.BaseTransport | None = None):
        # Lab indexer cert is self-signed; silence only that warning.
        warnings.filterwarnings("ignore", message=r"Unverified HTTPS request")
        self._client = httpx.Client(base_url=url, auth=(user, password), verify=verify, timeout=30,
                                    transport=transport)
        self.overlap = timedelta(seconds=overlap_s)
        self.page = page

    def poll_alerts(self, since: datetime) -> Iterator[tuple[Finding, dict]]:
        """Alerts with @timestamp >= since - overlap, oldest first. Callers dedupe on Finding.uid:
        the overlap re-reads recent alerts so ones indexed late are never skipped."""
        body = {
            "size": self.page,
            "query": {"bool": {"filter": [{"range": {"@timestamp": {"gte": _iso(since - self.overlap)}}}]}},
            "sort": [{"@timestamp": "asc"}, {"_id": "asc"}],
        }
        while True:
            r = self._client.post("/wazuh-alerts-*/_search", json=body)
            r.raise_for_status()
            hits = r.json()["hits"]["hits"]
            for h in hits:
                yield wazuh_to_finding(h["_id"], h["_source"]), h["_source"]
            if len(hits) < self.page:
                return
            body["search_after"] = hits[-1]["sort"]
