"""M4 actions: proposals, one approval per action, results, undo, and an audit row for every step."""
import pytest

from gd.actions import store
from gd.actions.store import Proposal
from helpers import case_of, falco
from gd.pipeline.ingest import ingest_findings

pytestmark = pytest.mark.core


def _case(conn, settings):
    (aid,) = ingest_findings(conn, [(falco("gd-dvwa"), {})], settings)
    return case_of(conn, aid)


def _p(kind="isolate_container", target="gd-dvwa", **kw):
    return Proposal(kind=kind, target=target, rationale="shell from web server", cited_ids=["alert:1"], **kw)


def _status(conn, aid):
    return conn.execute("SELECT status FROM actions WHERE id = %s", (aid,)).fetchone()["status"]


def _audits(conn):
    return [r["action"] for r in conn.execute("SELECT action FROM audit_log WHERE action LIKE 'action.%' ORDER BY id")]


def test_add_proposed_and_policy_rejected(conn, settings):
    c = _case(conn, settings)
    a = store.add(conn, c, _p(), "agent", None, actor="respond")
    b = store.add(conn, c, _p(target="gd-wazuh-manager"), "agent", "not a lab container", actor="respond")
    assert (_status(conn, a), _status(conn, b)) == ("proposed", "rejected_by_policy")
    assert conn.execute("SELECT policy_reason FROM actions WHERE id = %s", (b,)).fetchone()["policy_reason"]


def test_approve_twice_executes_once(conn, settings):
    a = store.add(conn, _case(conn, settings), _p(), "agent", None, actor="respond")
    assert store.approve(conn, a, actor="mission-control")["status"] == "approved"
    assert store.approve(conn, a, actor="mission-control") is None


def test_approve_refused_on_closed_case(conn, settings):
    c = _case(conn, settings)
    a = store.add(conn, c, _p(), "agent", None, actor="respond")
    conn.execute("UPDATE cases SET status = 'closed' WHERE id = %s", (c,))
    assert store.approve(conn, a, actor="x") is None and _status(conn, a) == "proposed"


def test_policy_rejected_cannot_be_approved(conn, settings):
    a = store.add(conn, _case(conn, settings), _p(), "agent", "nope", actor="respond")
    assert store.approve(conn, a, actor="x") is None


def test_failed_can_be_approved_again(conn, settings):
    a = store.add(conn, _case(conn, settings), _p(), "agent", None, actor="respond")
    store.approve(conn, a, actor="x")
    store.record(conn, a, False, {"error": "executor unreachable"}, actor="x")
    assert _status(conn, a) == "failed"
    assert store.approve(conn, a, actor="x")["status"] == "approved"


def test_reject_only_from_proposed(conn, settings):
    a = store.add(conn, _case(conn, settings), _p(), "agent", None, actor="respond")
    assert store.reject(conn, a, "not needed", actor="x") is True and _status(conn, a) == "rejected"
    assert store.reject(conn, a, "again", actor="x") is False


def test_undo_only_executed_and_reversible(conn, settings):
    c = _case(conn, settings)
    a = store.add(conn, c, _p(), "agent", None, actor="r")
    k = store.add(conn, c, _p(kind="kill_process", pid=4242), "agent", None, actor="r")
    assert store.begin_undo(conn, a, actor="x") is None  # not executed yet
    for x in (a, k):
        store.approve(conn, x, actor="x")
        store.record(conn, x, True, {"networks": ["gd-dmz"]} if x == a else {"pid": 4242}, actor="x")
    assert store.begin_undo(conn, k, actor="x") is None
    row = store.begin_undo(conn, a, actor="x")
    assert row["result"] == {"networks": ["gd-dmz"]}
    store.record_undo(conn, a, True, {"reconnected": ["gd-dmz"]}, actor="x")
    assert _status(conn, a) == "undone" and store.begin_undo(conn, a, actor="x") is None


def test_failed_undo_stays_executed(conn, settings):
    a = store.add(conn, _case(conn, settings), _p(), "agent", None, actor="r")
    store.approve(conn, a, actor="x")
    store.record(conn, a, True, {"networks": ["gd-dmz"]}, actor="x")
    store.record_undo(conn, a, False, {"error": "no such container"}, actor="x")
    assert _status(conn, a) == "executed"


def test_contained_lists_isolated_and_paused_not_undone(conn, settings):
    c = _case(conn, settings)
    ids = [store.add(conn, c, _p(kind=k, target=t), "agent", None, actor="r")
           for k, t in [("isolate_container", "gd-dvwa"), ("pause_container", "gd-ssh"), ("isolate_container", "gd-redis")]]
    for x in ids:
        store.approve(conn, x, actor="x")
        store.record(conn, x, True, {}, actor="x")
    store.record_undo(conn, ids[2], True, {}, actor="x")
    assert store.contained(conn) == {"gd-dvwa": "isolated", "gd-ssh": "paused"}
    assert [r["id"] for r in store.for_case(conn, c)] == ids


def test_every_transition_audited(conn, settings):
    c = _case(conn, settings)
    a = store.add(conn, c, _p(), "agent", None, actor="r")
    store.add(conn, c, _p(target="gd-x"), "agent", "bad", actor="r")
    store.approve(conn, a, actor="x")
    store.record(conn, a, True, {}, actor="x")
    store.record_undo(conn, a, True, {}, actor="x")
    assert _audits(conn) == ["action.proposed", "action.policy_rejected", "action.approved", "action.executed",
                             "action.undone"]


def test_proposal_limits():
    from pydantic import ValidationError
    for bad in ({"kind": "delete_everything"}, {"rationale": ""}, {"rationale": "x" * 501},
                {"cited_ids": ["a"] * 6}):
        with pytest.raises(ValidationError):
            Proposal(**{"kind": "isolate_container", "target": "gd-dvwa", "rationale": "r", "cited_ids": [], **bad})


def test_record_ignores_actions_not_approved(conn, settings):
    a = store.add(conn, _case(conn, settings), _p(), "agent", None, actor="r")
    assert store.record(conn, a, True, {}, actor="x") is False
    assert _status(conn, a) == "proposed" and "action.executed" not in _audits(conn)


def test_failed_action_can_be_undone(conn, settings):
    # a half-done isolate (some networks cut) must be restorable, not only retried
    a = store.add(conn, _case(conn, settings), _p(), "agent", None, actor="r")
    store.approve(conn, a, actor="x")
    store.record(conn, a, False, {"error": "boom", "networks": ["gd-attacker"]}, actor="x")
    assert store.begin_undo(conn, a, actor="x")["result"]["networks"] == ["gd-attacker"]
    store.record_undo(conn, a, True, {"reconnected": ["gd-attacker"]}, actor="x")
    assert _status(conn, a) == "undone"


def test_failed_undo_is_kept_on_the_row(conn, settings):
    a = store.add(conn, _case(conn, settings), _p(), "agent", None, actor="r")
    store.approve(conn, a, actor="x")
    store.record(conn, a, True, {"networks": ["gd-dmz"]}, actor="x")
    store.record_undo(conn, a, False, {"error": "no such container"}, actor="x")
    r = conn.execute("SELECT status, result FROM actions WHERE id = %s", (a,)).fetchone()
    assert r["status"] == "executed" and r["result"]["undo_error"] == "no such container"
    store.record_undo(conn, a, True, {"reconnected": ["gd-dmz"]}, actor="x")  # a later undo works
    r = conn.execute("SELECT status, result FROM actions WHERE id = %s", (a,)).fetchone()
    assert r["status"] == "undone" and "undo_error" not in r["result"]


def test_failed_action_that_changed_the_lab_counts_as_contained(conn, settings):
    c = _case(conn, settings)
    a = store.add(conn, c, _p(), "agent", None, actor="r")
    b = store.add(conn, c, _p(target="gd-ssh"), "agent", None, actor="r")
    for x, res in ((a, {"error": "timeout", "networks": ["gd-dmz"]}), (b, {"error": "refused"})):
        store.approve(conn, x, actor="x")
        store.record(conn, x, False, res, actor="x")
    assert store.contained(conn) == {"gd-dvwa": "isolated"}  # b changed nothing
