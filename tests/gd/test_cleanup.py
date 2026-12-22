"""`gd cleanup`: bulk-close open noise cases, never the demo's own."""
import pytest

from gd import cli
from gd.pipeline.ingest import ingest_findings
from gd.store import audit
from helpers import case_of, falco

pytestmark = pytest.mark.core


def _case(conn, settings, container, minutes):
    cid = case_of(conn, ingest_findings(conn, [(falco(container, minutes), {})], settings)[0])
    conn.commit()
    return cid


def _status(conn, cid):
    return conn.execute("SELECT status FROM cases WHERE id = %s", (cid,)).fetchone()["status"]


@pytest.fixture
def cases(conn, settings):
    s2 = _case(conn, settings, "gd-postgres", 0)        # scene 5 case: kept
    noise = _case(conn, settings, "gd-ssh", 60)          # closed
    guarded = _case(conn, settings, "gd-redis", 120)     # guarded steer case: kept
    audit.append(conn, "triage", "triage.guarded", {"case_id": guarded})
    conn.commit()
    return s2, noise, guarded


def test_cleanup_closes_noise_and_keeps_demo_cases(conn, cases):
    s2, noise, guarded = cases
    assert cli.main(["cleanup", "--yes"]) == 0
    assert (_status(conn, s2), _status(conn, noise), _status(conn, guarded)) == ("open", "closed", "open")
    log = conn.execute("SELECT payload FROM audit_log WHERE action = 'case.close'").fetchone()
    assert log["payload"] == {"case_id": noise, "reason": "bulk cleanup"}


def test_cleanup_asks_first_and_no_changes_nothing(conn, cases, monkeypatch):
    s2, noise, _ = cases
    monkeypatch.setattr("builtins.input", lambda _prompt: "n")
    assert cli.main(["cleanup"]) == 0  # declining is not an error
    assert _status(conn, noise) == "open"


def test_cleanup_keep_and_reason(conn, cases):
    _, noise, _ = cases
    assert cli.main(["cleanup", "--yes", "--keep", str(noise)]) == 0
    assert _status(conn, noise) == "open"


def test_only_newest_guarded_case_is_kept(conn, settings, cases):
    _, _, guarded = cases
    newer = _case(conn, settings, "gd-kali", 180)
    audit.append(conn, "triage", "triage.guarded", {"case_id": newer})
    conn.commit()
    assert cli.main(["cleanup", "--yes"]) == 0
    assert (_status(conn, guarded), _status(conn, newer)) == ("closed", "open")


def test_cleanup_reason_is_recorded(conn, cases):
    _, noise, _ = cases
    assert cli.main(["cleanup", "--yes", "--reason", "pre-demo"]) == 0
    log = conn.execute("SELECT payload FROM audit_log WHERE action = 'case.close'").fetchone()
    assert log["payload"] == {"case_id": noise, "reason": "pre-demo"}


def test_cleanup_without_a_terminal_closes_nothing(conn, cases, monkeypatch):
    _, noise, _ = cases

    def eof(_prompt):
        raise EOFError
    monkeypatch.setattr("builtins.input", eof)
    assert cli.main(["cleanup"]) == 0
    assert _status(conn, noise) == "open"


def test_cleanup_blank_reason_refused_before_listing(conn, cases, capsys):
    _, noise, _ = cases
    assert cli.main(["cleanup", "--yes", "--reason", " "]) == 2
    assert "#" not in capsys.readouterr().out and _status(conn, noise) == "open"


def test_demo_check_counts_guarded_case_as_the_demos(conn, cases):
    from gd.demo import check_db_state
    _, noise, _ = cases
    assert cli.main(["cleanup", "--yes"]) == 0
    assert next(c for c in check_db_state(conn) if c.name == "open cases").status == "ok"
