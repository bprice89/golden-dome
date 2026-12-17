"""Recorded Wazuh alerts and archive searches, replayed to score agents offline."""

import gzip
import json
import re
from datetime import datetime
from pathlib import Path

from pydantic import BaseModel, field_validator

from gd.agents.tools import Search


class Recording(BaseModel):
    name: str
    markers: list[str]
    start: datetime
    end: datetime
    alerts: list[dict]  # raw Wazuh _source plus _id
    searches: list[dict]  # {"index", "query", "size", "docs"}
    meta: dict = {}

    @field_validator("markers")
    @classmethod
    def _markers_ok(cls, v: list[str]) -> list[str]:
        # An empty marker would match every alert.
        if not v or any(not m.strip() for m in v):
            raise ValueError("markers must be a non-empty list of non-empty strings")
        return v


_REF = re.compile(r"\bref-([0-9a-f]{12})(?:-\d)?(?![0-9a-f])")


def drop_foreign(rec: Recording) -> tuple[Recording, int]:
    """Drop docs carrying another attack's ref marker (capture pads its window, so neighbours leak in)."""
    own = {m[:12] for m in rec.markers}

    def keep(doc: dict) -> bool:
        found = set(_REF.findall(json.dumps(doc)))
        return not found or bool(found & own)  # our marker outweighs an earlier attack's echo

    alerts = [a for a in rec.alerts if keep(a)]
    searches = [{**s, "docs": [d for d in s["docs"] if keep(d)]} for s in rec.searches]
    dropped = (len(rec.alerts) - len(alerts)) + sum(
        len(a["docs"]) - len(b["docs"]) for a, b in zip(rec.searches, searches)
    )
    out = rec.model_copy(
        update={
            "alerts": alerts,
            "searches": searches,
            "meta": {**rec.meta, "dropped_foreign": dropped},
        }
    )
    return out, dropped


def save(rec: Recording, path: Path) -> None:
    data = json.dumps(rec.model_dump(mode="json"), sort_keys=True)
    with gzip.open(path, "wt", encoding="utf-8") as f:
        f.write(data)


def load(path: Path) -> Recording:
    with gzip.open(path, "rt", encoding="utf-8") as f:
        return Recording.model_validate(json.loads(f.read()))


class ReplayMiss(Exception):
    """A search the recording has no answer for."""


def _key(index: str, query: dict, size: int) -> tuple[str, str, int]:
    return index, json.dumps(query, sort_keys=True), size


class RecordedSearch:
    def __init__(self, rec: Recording):
        self._docs = {
            _key(s["index"], s["query"], s["size"]): s["docs"] for s in rec.searches
        }

    def __call__(self, index: str, query: dict, size: int) -> list[dict]:
        try:
            return self._docs[_key(index, query, size)]
        except KeyError:
            raise ReplayMiss(
                f"no recorded search for index={index} size={size} query={query}"
            ) from None


class CapturingSearch:
    """Wraps a live search and records each call so it can be saved and replayed."""

    def __init__(self, live: Search):
        self._live = live
        self.captured: list[dict] = []

    def __call__(self, index: str, query: dict, size: int) -> list[dict]:
        docs = self._live(index, query, size)
        self.captured.append(
            {"index": index, "query": query, "size": size, "docs": docs}
        )
        return docs
