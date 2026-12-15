"""Case memory: only confirmed verdicts, found by shared entities or similarity, fading with age."""
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from gd import memory
from gd.pipeline.ingest import ingest_findings
from helpers import falco

pytestmark = pytest.mark.core
NOW = datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc)


class FakeEmbedder:
    model = "fake"

    def __init__(self, vec=None, fail=False):
        self.vec, self.fail, self.calls = vec or [1.0] + [0.0] * 767, fail, []

    def embed(self, text):
        self.calls.append(text)
        if self.fail:
            raise httpx.ConnectError("model missing")
        return self.vec


def _case(conn, settings, container="gd-postgres", minutes=0, severity_id=2, attacks=("T1059.004",)):
    ids = ingest_findings(conn, [(falco(container, minutes, severity_id=severity_id, attacks=list(attacks)), {})],
                          settings)
    conn.commit()
    return conn.execute("SELECT case_id FROM case_alerts WHERE alert_id = %s", (ids[0],)).fetchone()["case_id"]


def _age(conn, mem_id, days):
    conn.execute("UPDATE memory SET confirmed_at = %s WHERE id = %s", (NOW - timedelta(days=days), mem_id))


def test_confirm_writes_memory_and_audit(conn, settings):
    cid = _case(conn, settings)
    mid = memory.confirm_case(conn, cid, "benign", "nightly backup", actor="analyst-1")
    m = conn.execute("SELECT * FROM memory WHERE id = %s", (mid,)).fetchone()
    assert (m["case_id"], m["verdict"], m["notes"], m["source"], m["confirmed_by"]) == \
        (cid, "benign", "nightly backup", "analyst", "analyst-1")
    assert "asset:gd-postgres" in m["entities"] and m["techniques"] == ["T1059.004"] and m["embedding"] is None
    assert conn.execute("SELECT confirmed_verdict FROM cases WHERE id = %s", (cid,)).fetchone()["confirmed_verdict"] \
        == "benign"
    assert conn.execute("SELECT count(*) AS n FROM audit_log WHERE action = 'memory.confirm'").fetchone()["n"] == 1
    assert conn.execute("SELECT kind FROM jobs WHERE case_id = %s AND kind = 'memory_embed'", (cid,)).fetchone()


def test_confirm_twice_returns_none(conn, settings):
    cid = _case(conn, settings)
    assert memory.confirm_case(conn, cid, "benign", "a", actor="x") is not None
    assert memory.confirm_case(conn, cid, "malicious", "b", actor="x") is None
    assert conn.execute("SELECT count(*) AS n FROM memory").fetchone()["n"] == 1


def test_confirm_closed_or_missing_case_returns_none(conn, settings):
    cid = _case(conn, settings)
    conn.execute("UPDATE cases SET status = 'closed' WHERE id = %s", (cid,))
    assert memory.confirm_case(conn, cid, "benign", "a", actor="x") is None
    assert memory.confirm_case(conn, 999, "benign", "a", actor="x") is None


@pytest.mark.parametrize("verdict, notes, source", [("unknown", "n", "analyst"), ("benign", "  ", "analyst"),
                                                    ("benign", "n", "model")])
def test_confirm_rejects_bad_input(conn, settings, verdict, notes, source):
    cid = _case(conn, settings)
    with pytest.raises(ValueError):
        memory.confirm_case(conn, cid, verdict, notes, actor="x", source=source)


def test_embed_job_fills_768_vector(conn, settings):
    cid = _case(conn, settings)
    mid = memory.confirm_case(conn, cid, "benign", "n", actor="x")
    fe = FakeEmbedder()
    memory.embed_job(conn, cid, fe)
    assert conn.execute("SELECT vector_dims(embedding) AS d FROM memory WHERE id = %s", (mid,)).fetchone()["d"] == 768
    assert "gd-postgres" in fe.calls[0] and "T1059.004" in fe.calls[0]
    memory.embed_job(conn, cid, fe)  # already embedded: no second call
    assert len(fe.calls) == 1


def test_lookup_by_entity_overlap_without_embedding(conn, settings):
    old = _case(conn, settings, minutes=0)
    mid = memory.confirm_case(conn, old, "benign", "backup", actor="x")
    _age(conn, mid, 0)
    conn.execute("UPDATE cases SET status = 'closed' WHERE id = %s", (old,))
    new = _case(conn, settings, minutes=120)
    for emb in (None, FakeEmbedder(fail=True)):  # no embedder, or embed model missing: still works
        got = memory.lookup(conn, new, emb, now=NOW)
        assert [(g["memory_id"], g["verdict"], g["score"]) for g in got] == [(mid, "benign", 1.0)]


def test_lookup_by_similarity(conn, settings):
    old = _case(conn, settings, container="gd-redis")
    mid = memory.confirm_case(conn, old, "benign", "n", actor="x")
    memory.embed_job(conn, old, FakeEmbedder())
    _age(conn, mid, 0)
    new = _case(conn, settings, container="gd-postgres", minutes=120)  # no shared entity
    assert memory.lookup(conn, new, None, now=NOW) == []
    got = memory.lookup(conn, new, FakeEmbedder(), now=NOW)
    assert [(g["memory_id"], round(g["score"], 3)) for g in got] == [(mid, 1.0)]


def test_lookup_decays_with_age(conn, settings):
    old = _case(conn, settings)
    mid = memory.confirm_case(conn, old, "benign", "n", actor="x")
    new = _case(conn, settings, minutes=120)
    _age(conn, mid, 30)
    assert memory.lookup(conn, new, None, now=NOW)[0]["score"] == pytest.approx(0.5)
    _age(conn, mid, 90)  # 0.125 < 0.35: dropped
    assert memory.lookup(conn, new, None, now=NOW) == []


def test_lookup_excludes_own_case(conn, settings):
    cid = _case(conn, settings)
    memory.confirm_case(conn, cid, "benign", "n", actor="x")
    assert memory.lookup(conn, cid, None, now=NOW) == []


def test_third_benign_same_signature_is_flagged(conn, settings):
    ids = []
    for i in range(3):
        cid = _case(conn, settings, minutes=i * 120)
        ids.append(memory.confirm_case(conn, cid, "benign", f"n{i}", actor="x"))
        conn.execute("UPDATE cases SET status = 'closed' WHERE id = %s", (cid,))
    flags = [conn.execute("SELECT repeat_benign FROM memory WHERE id = %s", (m,)).fetchone()["repeat_benign"]
             for m in ids]
    assert flags == [False, False, True]
    assert conn.execute("SELECT count(*) AS n FROM audit_log WHERE action = 'memory.repeat_benign'"
                        ).fetchone()["n"] == 1


def test_high_severity_case_marks_matches_withheld(conn, settings):
    old = _case(conn, settings)
    memory.confirm_case(conn, old, "benign", "n", actor="x")
    conn.execute("UPDATE memory SET confirmed_at = %s", (NOW,))
    conn.execute("UPDATE cases SET status = 'closed' WHERE id = %s", (old,))
    new = _case(conn, settings, minutes=120, severity_id=4)
    got = memory.lookup(conn, new, None, now=NOW)
    assert got and all(g["withheld_high_severity"] for g in got)


def test_ollama_embedder_request():
    seen = []

    def handler(req):
        seen.append(req)
        return httpx.Response(200, json={"embeddings": [[0.5] * 768]})
    e = memory.OllamaEmbedder("http://x", "nomic-embed-text:v1.5", transport=httpx.MockTransport(handler))
    assert e.embed("hello") == [0.5] * 768 and seen[0].url.path == "/api/embed"


def test_repeat_benign_flag_covers_every_memory_of_the_pattern(conn, settings):
    mids = []
    for i in range(3):
        cid = _case(conn, settings, minutes=i * 120)
        mids.append(memory.confirm_case(conn, cid, "benign", f"n{i}", actor="x"))
        conn.execute("UPDATE cases SET status = 'closed' WHERE id = %s", (cid,))
    conn.execute("UPDATE memory SET confirmed_at = %s", (NOW,))
    new = _case(conn, settings, minutes=600)
    got = memory.lookup(conn, new, None, now=NOW)
    assert sorted(g["memory_id"] for g in got) == sorted(mids) and all(g["repeat_benign"] for g in got)


def test_same_asset_different_activity_is_not_a_match(conn, settings):
    old = _case(conn, settings, attacks=())  # e.g. the confirmed backup: shell, no technique
    memory.confirm_case(conn, old, "benign", "nightly backup", actor="x")
    conn.execute("UPDATE memory SET confirmed_at = %s", (NOW,))
    conn.execute("UPDATE cases SET status = 'closed' WHERE id = %s", (old,))
    ids = ingest_findings(conn, [(falco("gd-postgres", 120, title="web child reads secrets", attacks=["T1552.001"]),
                                  {})], settings)
    new = conn.execute("SELECT case_id FROM case_alerts WHERE alert_id = %s", (ids[0],)).fetchone()["case_id"]
    assert memory.lookup(conn, new, None, now=NOW) == []


def test_signature_includes_titles(conn, settings):
    a = _case(conn, settings, attacks=())
    ids = ingest_findings(conn, [(falco("gd-postgres", 120, title="something else", attacks=[]), {})], settings)
    b = conn.execute("SELECT case_id FROM case_alerts WHERE alert_id = %s", (ids[0],)).fetchone()["case_id"]
    assert memory._signature(memory._profile(conn, a)) != memory._signature(memory._profile(conn, b))
