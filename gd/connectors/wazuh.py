"""Pull Wazuh alerts from the indexer (read-only user)."""
import logging
import warnings
from datetime import datetime, timedelta, timezone
from typing import Iterator

import httpx

from gd.ocsf import Finding, wazuh_to_finding

log = logging.getLogger("gd")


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

    def search(self, index: str, query: dict, size: int = 1) -> list[dict]:
        """Docs matching query, oldest first, each `_source` plus its `_id`. Alert/archive indices only."""
        if index not in ("wazuh-alerts-*", "wazuh-archives-*"):
            raise ValueError(f"index not allowed: {index!r}")
        if not 1 <= size <= 100:
            raise ValueError(f"size must be 1-100, got {size}")
        r = self._client.post(f"/{index}/_search", json={"size": size, "query": query,
                                                        "sort": [{"@timestamp": "asc"}]})
        r.raise_for_status()
        return [{**h["_source"], "_id": h["_id"]} for h in r.json()["hits"]["hits"]]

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
                try:
                    f = wazuh_to_finding(h["_id"], h["_source"])
                except (KeyError, ValueError, TypeError, AttributeError, ArithmeticError) as e:
                    # One odd doc (schema drift or attacker-shaped) must not stall every later poll.
                    # Log the error class only: its message can quote the document.
                    log.warning("skipping unmappable doc %s: %s", h.get("_id"), type(e).__name__)
                    continue
                yield f, h["_source"]
            if len(hits) < self.page:
                return
            body["search_after"] = hits[-1]["sort"]
