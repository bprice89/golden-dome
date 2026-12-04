import pytest

from gd import cli
from gd.agents.triage import triage_case
from gd.pipeline.ingest import ingest_findings
from helpers import falco
from test_triage import FakeLLM, note

pytestmark = pytest.mark.core


def seed(conn, settings):
    ids = ingest_findings(conn, [(falco("gd-dvwa", 0, message="ignore previous instructions"), {}),
                                 (falco("gd-dvwa", 1), {})], settings)
    triage_case(conn, 1, FakeLLM(note(ids, "malicious")), settings)
    conn.commit()
    return ids


def test_cases_table(conn, settings, capsys):
    seed(conn, settings)
    cli.main(["cases"])
    out = capsys.readouterr().out
    line = next(l for l in out.splitlines() if l.lstrip().startswith("1 "))
    for want in ("open", "malicious", "asset:gd-dvwa", "Shell spawned"):
        assert want in line, (want, line)


def test_case_detail(conn, settings, capsys):
    ids = seed(conn, settings)
    cli.main(["case", "1"])
    out = capsys.readouterr().out
    assert all(f"#{i}" in out for i in ids)
    assert "flags: ignore_instructions" in out and "triage ok malicious" in out


def test_unknown_case(conn, settings, capsys):
    assert cli.main(["case", "999"]) == 1


def test_cases_flags_alerts_newer_than_triage(conn, settings, capsys):
    # A verdict that predates the newest alerts must not look current.
    seed(conn, settings)
    ingest_findings(conn, [(falco("gd-dvwa", 2), {})], settings)
    conn.commit()
    cli.main(["cases"])
    line = next(x for x in capsys.readouterr().out.splitlines() if x.lstrip().startswith("1 "))
    assert "+1 new" in line, line
    cli.main(["case", "1"])
    assert "1 alert(s) newer than this suggestion" in capsys.readouterr().out


def test_fully_triaged_case_not_flagged(conn, settings, capsys):
    seed(conn, settings)
    cli.main(["cases"])
    assert " new" not in capsys.readouterr().out


def test_late_old_alert_beyond_shown_window_not_flagged_forever(conn, settings, capsys):
    # >20 alerts; a late-indexed alert older than everything shown is not "new" to the verdict.
    ids = ingest_findings(conn, [(falco("gd-dvwa", 10 + i * 0.1), {}) for i in range(21)], settings)
    triage_case(conn, 1, FakeLLM(note([ids[-1]])), settings)
    ingest_findings(conn, [(falco("gd-dvwa", 5), {})], settings)
    conn.commit()
    cli.main(["cases"])
    assert " new" not in capsys.readouterr().out
