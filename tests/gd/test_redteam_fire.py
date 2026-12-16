"""Payload quoting for the DVWA command-injection carrier."""

import shlex

from gd.redteam.fire import dvwa_command, fire_argv


def test_payload_is_quoted():
    t = "x'; touch /tmp/p; $(id) \n y"
    assert shlex.split(dvwa_command(t))[-1] == t
    assert dvwa_command(t).startswith("127.0.0.1 ; echo ")
    assert len(fire_argv(t)) == 3
