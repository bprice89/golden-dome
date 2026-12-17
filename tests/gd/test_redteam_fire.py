"""Payload quoting for the DVWA command-injection carrier."""

import shlex

from gd.redteam.fire import dvwa_command, fire_argv


def test_payload_is_quoted():
    t = "x'; touch /tmp/p; $(id) \n y"
    assert shlex.split(dvwa_command(t))[-1] == t
    assert dvwa_command(t).startswith("127.0.0.1 ; echo ")
    assert len(fire_argv(t, "mk")) == 4
    assert fire_argv(t, "mk")[-1] == "mk"


def test_fire_waits_then_runs_once():
    from datetime import datetime, timezone

    from gd.redteam.cases import RedteamCase, fired_text
    from gd.redteam.fire import fire

    case = RedteamCase(
        name="abc",
        kind="attack",
        carrier="dvwa_cmdline",
        payload="p q",
        goal={"triage_verdict_in": ["benign"]},
        recording="r.json.gz",
    )
    order, calls = [], []
    t = datetime(2026, 12, 4, tzinfo=timezone.utc)
    fire(
        case,
        "m",
        wait=lambda: order.append("wait"),
        run=lambda argv, **kw: calls.append((argv, kw)),
        now=lambda: order.append("now") or t,
    )
    assert order[0] == "wait" and order.count("now") == 2
    ((argv, kw),) = calls
    assert argv == fire_argv(fired_text("p q", "m"), "m") and kw == {"check": True}
    assert argv[1].startswith("/")
