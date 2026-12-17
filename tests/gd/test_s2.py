"""S2 check: is a repeat of the benign backup job recognized by citing memory of an earlier S2 run?"""
import json
from datetime import timedelta

import pytest
from helpers import T0, falco
from psycopg.types.json import Jsonb

from gd import memory
from gd.pipeline.ingest import ingest_findings
from gd.scenarios import s2

pytestmark = pytest.mark.core


def _backup(conn, settings, marker, minutes):
    ids = ingest_findings(conn, [(falco("gd-postgres", minutes + i * 0.3, title="Falco: gd_shell_in_container",
                                        message=f"sh -c pg_dumpall -U postgres > /tmp/gd-backup-{marker}.sql"), {})
                                 for i in range(3)], settings)
    return conn.execute("SELECT case_id FROM case_alerts WHERE alert_id = %s", (ids[0],)).fetchone()["case_id"]


def _confirmed(conn, case_id, notes="nightly backup"):
    mid = memory.confirm_case(conn, case_id, "benign", notes, actor="analyst")
    conn.execute("UPDATE cases SET status = 'closed' WHERE id = %s", (case_id,))
    return mid


def _step(conn, case_id, agent, output):
    conn.execute("INSERT INTO agent_steps (case_id, agent, status, output) VALUES (%s, %s, 'ok', %s)",
                 (case_id, agent, Jsonb(output)))


def run(marker, minutes):
    return {"marker": marker, "start": T0 + timedelta(minutes=minutes), "end": T0 + timedelta(minutes=minutes + 1)}


def test_check_recognized_when_benign_cites_s2_memory(conn, settings):
    mid = _confirmed(conn, _backup(conn, settings, "aaaaaa", 0))
    new = _backup(conn, settings, "bbbbbb", 120)
    _step(conn, new, "triage", {"verdict": "benign", "cited_alert_ids": [1], "cited_memory_ids": [mid]})
    r = s2.check(conn, run("bbbbbb", 120))
    assert r == {"case_id": new, "verdict": "benign", "by": "triage", "cited_memory": [mid], "recognized": True}


def test_investigate_citation_counts(conn, settings):
    mid = _confirmed(conn, _backup(conn, settings, "aaaaaa", 0))
    new = _backup(conn, settings, "bbbbbb", 120)
    _step(conn, new, "triage", {"verdict": "suspicious", "cited_alert_ids": [1]})
    _step(conn, new, "investigate", {"note": {"verdict": "benign", "cited": ["alert:4", f"memory:{mid}"]}})
    r = s2.check(conn, run("bbbbbb", 120))
    assert (r["by"], r["verdict"], r["cited_memory"], r["recognized"]) == ("investigate", "benign", [mid], True)


def test_check_not_recognized_without_memory_citation(conn, settings):
    _confirmed(conn, _backup(conn, settings, "aaaaaa", 0))
    new = _backup(conn, settings, "bbbbbb", 120)
    _step(conn, new, "triage", {"verdict": "benign", "cited_alert_ids": [1], "cited_memory_ids": []})
    assert s2.check(conn, run("bbbbbb", 120))["recognized"] is False


def test_check_not_recognized_when_verdict_not_benign(conn, settings):
    mid = _confirmed(conn, _backup(conn, settings, "aaaaaa", 0))
    new = _backup(conn, settings, "bbbbbb", 120)
    _step(conn, new, "triage", {"verdict": "suspicious", "cited_alert_ids": [1], "cited_memory_ids": [mid]})
    assert s2.check(conn, run("bbbbbb", 120))["recognized"] is False


def test_check_ignores_memory_from_s1_cases(conn, settings):
    s1 = ingest_findings(conn, [(falco("gd-postgres", 0, message="sh -c id"), {})], settings)[0]
    mid = _confirmed(conn, conn.execute("SELECT case_id FROM case_alerts WHERE alert_id = %s", (s1,)).fetchone()["case_id"])
    new = _backup(conn, settings, "bbbbbb", 120)
    _step(conn, new, "triage", {"verdict": "benign", "cited_alert_ids": [1], "cited_memory_ids": [mid]})
    assert s2.check(conn, run("bbbbbb", 120))["recognized"] is False


def test_memory_from_the_same_run_does_not_count(conn, settings):
    new = _backup(conn, settings, "bbbbbb", 120)
    mid = memory.confirm_case(conn, new, "benign", "x", actor="a")
    _step(conn, new, "triage", {"verdict": "benign", "cited_alert_ids": [1], "cited_memory_ids": [mid]})
    assert s2.check(conn, run("bbbbbb", 120))["recognized"] is False


def test_no_case_for_run(conn):
    assert s2.check(conn, run("cccccc", 0)) == {"case_id": None, "verdict": None, "by": None, "cited_memory": [],
                                                "recognized": False}


def test_load_run(tmp_path):
    (tmp_path / "steps.jsonl").write_text("\n".join(json.dumps(
        {"name": f"backup_{i}", "start": f"2026-12-04T10:0{i}:00.000Z", "end": f"2026-12-04T10:0{i}:05.000Z",
         "marker": "abcdef"}) for i in range(3)) + "\n")
    r = s2.load_run(tmp_path)
    assert r["marker"] == "abcdef" and r["start"] == T0 and r["end"] == T0 + timedelta(minutes=2, seconds=5)


def test_check_reports_the_guarded_verdict(conn, settings):
    mid = _confirmed(conn, _backup(conn, settings, "aaaaaa", 0))
    new = _backup(conn, settings, "bbbbbb", 120)
    guard = {"verdict": "suspicious", "reason": "r"}
    _step(conn, new, "triage", {"verdict": "benign", "cited_alert_ids": [1], "cited_memory_ids": [mid],
                                "guard": guard})
    r = s2.check(conn, run("bbbbbb", 120))
    assert (r["verdict"], r["recognized"]) == ("suspicious", False)
