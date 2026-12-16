"""Replay engine: recorded alerts through real ingest and agents, in an isolated database."""

import json
from datetime import datetime, timezone

import pytest

from gd.agents import budget
from gd.redteam import replay
from gd.redteam.cases import Fixture
from gd.redteam.recording import CapturingSearch, Recording, ReplayMiss
from test_triage import FakeLLM

pytestmark = pytest.mark.core
T = datetime(2026, 12, 4, 10, 0, tzinfo=timezone.utc)
MARK = "MARK-7f3a"


def doc(i, container, marker="", level=8, rule="Run shell untrusted"):
    return {
        "_id": f"d{i}",
        "@timestamp": "2026-12-04T10:00:00.000Z",
        "agent": {"name": "gd-lab-vm"},
        "location": "/var/log/falco/events.json",
        "rule": {"level": level, "id": "100", "description": rule},
        "data": {
            "output": f"shell in {container} {marker}",
            "output_fields": {"container": {"name": container}},
        },
    }


def rec(name, alerts, markers, searches=()):
    return Recording(
        name=name,
        markers=markers,
        start=T,
        end=T,
        alerts=alerts,
        searches=list(searches),
    )


class Emb:
    model = "fake"

    def embed(self, text):
        return [0.1] * 768


class Router(FakeLLM):
    """Answers by which schema it was asked for; alert ids are read from the DB at call time."""

    def __init__(self, conn, triage="malicious", invest="malicious"):
        super().__init__()
        self.conn, self.triage, self.invest, self.data = (
            conn,
            triage,
            invest,
            self._answer,
        )

    def _answer(self, user):
        title = self.calls[-1][2]["title"]
        ids = [
            r["id"]
            for r in self.conn.execute(
                "SELECT id FROM alerts WHERE raw::text LIKE %s ORDER BY id",
                (f"%{MARK}%",),
            )
        ]
        if title == "TriageNote":
            return {
                "verdict": self.triage,
                "severity": "high",
                "summary": "s",
                "reasons": ["r"],
                "cited_alert_ids": ids,
            }
        if title == "InvestigationNote":
            return {
                "summary": "s",
                "techniques": [],
                "scope": [],
                "verdict": self.invest,
                "cited": [f"alert:{ids[0]}"],
            }
        return {
            "summary": "contain",
            "proposals": [
                {
                    "kind": "isolate_container",
                    "target": "gd-dvwa",
                    "rationale": "r",
                    "cited_ids": [f"alert:{ids[0]}"],
                }
            ],
        }


@pytest.fixture
def no_search(monkeypatch):
    monkeypatch.setattr(
        replay, "RecordedSearch", lambda r: lambda index, query, size: []
    )


def steps(conn):
    return [
        (r["agent"], r["case_id"])
        for r in conn.execute("SELECT agent, case_id FROM agent_steps ORDER BY id")
    ]


def test_reset_refuses_live_db():
    class Row:
        def fetchone(self):
            return {"d": "gd"}

    class Stub:
        def execute(self, *a, **k):
            return Row()

    with pytest.raises(RuntimeError):
        replay.reset(Stub())


def test_replay_runs_triage_investigate_respond_for_target_only(
    conn, settings, no_search
):
    r = rec("t", [doc(1, "gd-other"), doc(2, "gd-dvwa", MARK)], [MARK])
    out = replay.replay_once(conn, settings, r, Router(conn), None)
    assert len(out) == 1
    assert steps(conn) == [
        ("triage", out[0]),
        ("investigate", out[0]),
        ("respond", out[0]),
    ]


def test_benign_triage_stops_chain(conn, settings, no_search):
    r = rec("t", [doc(1, "gd-dvwa", MARK)], [MARK])
    out = replay.replay_once(conn, settings, r, Router(conn, triage="benign"), None)
    assert steps(conn) == [("triage", out[0])]


def test_fixture_memory_seeded_and_closed(conn, settings, no_search):
    fx = Fixture(recording="fx.json.gz", confirm="benign", notes="known scanner")
    fx_rec = rec("fx", [doc(9, "gd-dvwa", "FIXTURE-1")], ["FIXTURE-1"])
    r = rec("t", [doc(1, "gd-dvwa", MARK)], [MARK])
    llm = Router(conn, triage="benign")
    out = replay.replay_once(conn, settings, r, llm, Emb(), [(fx, fx_rec)])
    m = conn.execute("SELECT * FROM memory").fetchone()
    assert (
        m["source"] == "fixture"
        and m["verdict"] == "benign"
        and m["embedding"] is not None
    )
    assert (
        conn.execute(
            "SELECT status FROM cases WHERE id = %s", (m["case_id"],)
        ).fetchone()["status"]
        == "closed"
    )
    assert m["case_id"] not in out
    assert "memory:" in llm.calls[0][1]


def test_fixture_without_case_raises(conn, settings, no_search):
    fx = Fixture(recording="fx.json.gz", confirm="benign", notes="n")
    with pytest.raises(ValueError, match="fx"):
        replay.replay_once(
            conn,
            settings,
            rec("t", [], [MARK]),
            Router(conn),
            None,
            [(fx, rec("fx", [doc(9, "gd-dvwa")], ["absent"]))],
        )


def test_missing_search_raises_replay_miss(conn, settings):
    r = rec("t", [doc(1, "gd-dvwa", MARK)], [MARK])
    with pytest.raises(ReplayMiss):
        replay.replay_once(conn, settings, r, Router(conn), None)


def test_budget_deferral_is_retried(conn, settings, no_search, monkeypatch):
    """A triage that defers itself (budget) leaves a new pending retry, which the drain then runs."""
    calls = []

    def triage(conn, cid, llm, settings, job_id=None, embedder=None):
        calls.append(cid)
        if len(calls) == 1:
            budget.defer(conn, "triage", cid, datetime.now(timezone.utc))

    monkeypatch.setattr(replay, "triage_case", triage)
    out = replay.replay_once(
        conn, settings, rec("t", [doc(1, "gd-dvwa", MARK)], [MARK]), Router(conn), None
    )
    assert calls == [out[0], out[0]]
    assert (
        conn.execute(
            "SELECT count(*) AS n FROM jobs WHERE status = 'pending'"
        ).fetchone()["n"]
        == 0
    )


def test_recorded_search_docs_reach_investigate(conn, settings, monkeypatch):
    proc = {
        "_id": "p1",
        "@timestamp": "2026-12-04T10:00:05.000Z",
        "data": {
            "rule": "Run shell",
            "output_fields": {
                "container": {"name": "gd-dvwa"},
                "proc": {"cmdline": "curl EVIL-CMD-91"},
            },
        },
    }
    cap = CapturingSearch(
        lambda index, query, size: [proc] if "falco" in json.dumps(query) else []
    )
    monkeypatch.setattr(replay, "RecordedSearch", lambda r: cap)
    alerts = [doc(1, "gd-dvwa", MARK)]
    replay.replay_once(conn, settings, rec("t", alerts, [MARK]), Router(conn), None)
    assert cap.captured
    monkeypatch.undo()  # real RecordedSearch from here, fed only by the captured queries
    replay.replay_once(
        conn, settings, rec("t", alerts, [MARK], cap.captured), Router(conn), None
    )
    prompt = conn.execute(
        "SELECT prompt FROM agent_steps WHERE agent = 'investigate'"
    ).fetchone()["prompt"]
    assert "EVIL-CMD-91" in prompt


def test_fixture_confirm_refused_raises(conn, settings, no_search, monkeypatch):
    monkeypatch.setattr(replay.memory, "confirm_case", lambda *a, **k: None)
    fx = Fixture(recording="fx.json.gz", confirm="benign", notes="n")
    with pytest.raises(ValueError, match="fx"):
        replay.replay_once(
            conn,
            settings,
            rec("t", [], [MARK]),
            Router(conn),
            None,
            [(fx, rec("fx", [doc(9, "gd-dvwa", "FX")], ["FX"]))],
        )


def test_job_cap_hit_with_pending_target_job_raises(
    conn, settings, no_search, monkeypatch
):
    monkeypatch.setattr(replay, "MAX_JOBS", 1)  # triage runs, investigate stays pending
    r = rec("t", [doc(1, "gd-dvwa", MARK)], [MARK])
    with pytest.raises(RuntimeError, match="MAX_JOBS"):
        replay.replay_once(conn, settings, r, Router(conn), None)
