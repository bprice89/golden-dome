import json
from datetime import datetime, timezone
from pathlib import Path

import httpx
import pytest

from gd.connectors.wazuh import WazuhConnector

FIX = json.loads((Path(__file__).parent / "fixtures/wazuh/falco_shell.json").read_text())
SINCE = datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc)


def hit(i: int, ts: str = "2026-12-04T10:00:00.000Z"):
    src = dict(FIX["_source"], **{"@timestamp": ts})
    return {"_id": f"doc{i}", "_source": src, "sort": [ts, f"doc{i}"]}


def connector(pages: list[list[dict]], seen: list[dict], status: int = 200):
    def handler(req: httpx.Request):
        seen.append(json.loads(req.content))
        if status != 200:
            return httpx.Response(status, json={"error": "nope"})
        return httpx.Response(200, json={"hits": {"hits": pages.pop(0) if pages else []}})
    return WazuhConnector("https://idx", "u", "p", page=500, transport=httpx.MockTransport(handler))


def test_pages_with_search_after():
    seen = []
    c = connector([[hit(i) for i in range(500)], [hit(i) for i in range(500, 503)]], seen)
    out = list(c.poll_alerts(SINCE))
    assert len(out) == 503
    assert "search_after" not in seen[0]
    assert seen[1]["search_after"] == ["2026-12-04T10:00:00.000Z", "doc499"]
    assert len(seen) == 2  # a short page ends the poll


def test_query_uses_overlap():
    seen = []
    list(connector([[]], seen).poll_alerts(SINCE))
    rng = seen[0]["query"]["bool"]["filter"][0]["range"]["@timestamp"]
    assert rng["gte"] == "2026-12-04T09:58:00.000Z"


def test_late_indexed_alert_not_missed():
    # First poll saw A@10:00:00; cursor moves to 10:00:00. B@09:59:30 is indexed late.
    seen = []
    c = connector([[hit(1, "2026-12-04T09:59:30.000Z"), hit(2, "2026-12-04T10:00:00.000Z")]], seen)
    uids = [f.uid for f, _ in c.poll_alerts(SINCE)]
    assert "doc1" in uids  # the overlap window still covers B
    assert seen[0]["query"]["bool"]["filter"][0]["range"]["@timestamp"]["gte"] <= "2026-12-04T09:59:30.000Z"


def test_yields_finding_and_raw():
    f, raw = next(connector([[hit(7)]], []).poll_alerts(SINCE))
    assert f.uid == "doc7" and f.container == "gd-dvwa"
    assert raw["rule"]["id"] == FIX["_source"]["rule"]["id"]


def test_auth_failure_raises():
    with pytest.raises(httpx.HTTPStatusError):
        list(connector([], [], status=401).poll_alerts(SINCE))


def test_unmappable_doc_skipped():
    bad = {"_id": "bad", "_source": {"rule": {"level": "high"}}, "sort": ["x", "bad"]}
    out = [f.uid for f, _ in connector([[bad, hit(2)]], []).poll_alerts(SINCE)]
    assert out == ["doc2"]


@pytest.mark.parametrize("name,want", [("gd-ssh", "gd-ssh"), ("3434f951558e_gd-ssh", "gd-ssh"),
                                       ("null", None), ("host", None), ("", None)])
def test_container_name_normalized(name, want):
    src = json.loads(json.dumps(FIX["_source"]))
    src["data"]["output_fields"]["container"]["name"] = name
    from gd.ocsf import wazuh_to_finding
    assert wazuh_to_finding("d", src).container == want


def test_overflowing_level_skipped():
    # 1e400 parses to inf; int(inf) raises OverflowError, which must not escape the poll.
    body = json.dumps({"hits": {"hits": [hit(2)]}}).replace(
        '"hits": [', '"hits": [{"_id": "bad", "_source": {"@timestamp": "2026-12-04T10:00:00Z", '
                     '"rule": {"level": 1e400}}, "sort": ["x", "bad"]}, ', 1)
    t = httpx.MockTransport(lambda req: httpx.Response(200, content=body.encode()))
    out = [f.uid for f, _ in WazuhConnector("https://idx", "u", "p", transport=t).poll_alerts(SINCE)]
    assert out == ["doc2"]
