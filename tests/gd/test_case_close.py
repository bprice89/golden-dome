import pytest

from gd import cli
from gd.cases import close_case
from gd.mission.queries import cases, node_cases
from gd.pipeline.ingest import ingest_findings
from helpers import case_of, falco

pytestmark = pytest.mark.core


def _case(conn, settings, minutes=0):
    ids = ingest_findings(conn, [(falco("gd-ssh", minutes), {})], settings)
    conn.commit()
    return case_of(conn, ids[0])


def test_close_marks_closed_and_audits(conn, settings):
    cid = _case(conn, settings)
    assert close_case(conn, cid, "wazuh self-noise at startup", actor="operator") is True
    row = conn.execute("SELECT status FROM cases WHERE id = %s", (cid,)).fetchone()
    log = conn.execute("SELECT actor, action, payload FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    assert row["status"] == "closed"
    assert (log["actor"], log["action"], log["payload"]) == (
        "operator", "case.close", {"case_id": cid, "reason": "wazuh self-noise at startup"})


def test_close_drops_pending_triage(conn, settings):
    cid = _case(conn, settings)
    assert conn.execute("SELECT count(*) AS n FROM jobs WHERE case_id = %s AND status = 'pending'", (cid,)).fetchone()["n"] == 1
    close_case(conn, cid, "noise")
    assert conn.execute("SELECT count(*) AS n FROM jobs WHERE case_id = %s AND status = 'pending'", (cid,)).fetchone()["n"] == 0


@pytest.mark.parametrize("reason", ["", "   "])
def test_close_needs_a_reason(conn, settings, reason):
    cid = _case(conn, settings)
    with pytest.raises(ValueError):
        close_case(conn, cid, reason)


def test_close_unknown_or_closed_is_false(conn, settings):
    cid = _case(conn, settings)
    assert close_case(conn, 999, "x") is False
    assert close_case(conn, cid, "x") is True
    assert close_case(conn, cid, "again") is False
    assert conn.execute("SELECT count(*) AS n FROM audit_log WHERE action = 'case.close'").fetchone()["n"] == 1


def test_closed_case_leaves_board_and_new_alert_opens_new_case(conn, settings):
    cid = _case(conn, settings)
    close_case(conn, cid, "noise")
    conn.commit()
    assert cases(conn) == [] and "gd-ssh" not in node_cases(conn)
    assert _case(conn, settings, minutes=1) != cid


def test_cli_close(conn, settings, capsys):
    cid = _case(conn, settings)
    assert cli.main(["close", str(cid), "--reason", "startup noise"]) == 0
    assert "closed" in capsys.readouterr().out
    assert cli.main(["close", str(cid), "--reason", "again"]) == 1


def test_cli_close_requires_reason(conn, settings):
    cid = _case(conn, settings)
    with pytest.raises(SystemExit):
        cli.main(["close", str(cid)])


def test_close_waits_for_grouping(conn, settings):
    # Grouping holds lock 4243 while it picks a case; closing mid-decision would hide the new alert.
    import threading

    from gd.store.db import connect
    cid = _case(conn, settings)
    other = connect(settings)
    done = threading.Event()
    try:
        other.execute("SELECT pg_advisory_xact_lock(4243)")
        t = threading.Thread(target=lambda: (close_case(conn, cid, "noise"), done.set()), daemon=True)
        t.start()
        blocked = not done.wait(0.5)
    finally:
        other.rollback()
        other.close()
    t.join(5)
    assert blocked and done.is_set()  # waited for grouping, then closed


def test_triage_skips_closed_case(conn, settings):
    from gd.agents.triage import triage_case
    from test_triage import FakeLLM, note
    cid = _case(conn, settings)
    ids = [r["alert_id"] for r in conn.execute("SELECT alert_id FROM case_alerts WHERE case_id = %s", (cid,))]
    close_case(conn, cid, "noise")
    llm = FakeLLM(note(ids, "malicious"))
    assert triage_case(conn, cid, llm, settings) is None
    assert llm.calls == []  # no tokens spent
    assert conn.execute("SELECT triage_verdict FROM cases WHERE id = %s", (cid,)).fetchone()["triage_verdict"] is None


def test_verdict_not_written_if_closed_during_llm_call(conn, settings):
    from gd.agents.triage import triage_case
    from test_triage import FakeLLM, note
    cid = _case(conn, settings)
    ids = [r["alert_id"] for r in conn.execute("SELECT alert_id FROM case_alerts WHERE case_id = %s", (cid,))]

    def close_then_answer(user):
        conn.execute("UPDATE cases SET status = 'closed' WHERE id = %s", (cid,))
        return note(ids, "malicious")
    triage_case(conn, cid, FakeLLM(close_then_answer), settings)
    assert conn.execute("SELECT triage_verdict FROM cases WHERE id = %s", (cid,)).fetchone()["triage_verdict"] is None
    # The spend is still recorded, but not as an "ok" suggestion.
    assert [r["status"] for r in conn.execute("SELECT status FROM agent_steps WHERE case_id = %s", (cid,))] == ["closed"]


def test_cli_close_blank_reason_is_usage_error(conn, settings, capsys):
    cid = _case(conn, settings)
    assert cli.main(["close", str(cid), "--reason", "  "]) == 2
    assert "reason" in capsys.readouterr().err


def test_close_rejects_pending_proposals(conn, settings):
    from gd.actions import store
    from gd.actions.store import Proposal
    cid = _case(conn, settings)
    pending = store.add(conn, cid, Proposal(kind="isolate_container", target="gd-ssh", rationale="r"), "agent", None,
                        actor="respond")
    assert close_case(conn, cid, "done with it")
    row = conn.execute("SELECT status, decided_by, decision_note FROM actions WHERE id = %s", (pending,)).fetchone()
    assert row["status"] == "rejected" and row["decided_by"] == "operator" and "case closed" in row["decision_note"]
    acts = [r["action"] for r in conn.execute("SELECT action FROM audit_log ORDER BY id")]
    assert acts[-2:] == ["action.rejected", "case.close"]
