"""The laptop's Docker healthcheck is exempt from gd_shell_in_container by its exact command line, nothing looser."""
import re
import shlex
from pathlib import Path

import pytest

import yaml

ROOT = Path(__file__).resolve().parents[2]


def _health_cmd() -> str:
    test = yaml.safe_load((ROOT / "lab/compose/laptop.yml").read_text())["services"]["laptop"]["healthcheck"]["test"]
    assert test[0] == "CMD-SHELL"
    return test[1]


def _rules() -> dict:
    return {r.get("macro") or r.get("rule") or r.get("list"): r
            for r in yaml.safe_load((ROOT / "lab/sensors/falco/gd_rules.yaml").read_text())}


def test_healthcheck_has_no_quotes():
    # Falco shows sh -c's argument verbatim; quote-free keeps the exact-match string simple to get right.
    assert '"' not in _health_cmd() and "'" not in _health_cmd()


def test_exemption_is_exactly_this():
    # Whole condition pinned, so it can't be widened. Image or name: Falco sometimes reports a blank image
    # for locally built images, and keeps compose's temporary "<id>_gd-laptop" name after a recreate.
    # Exepath: dash only, not any file named sh.
    cond = " ".join(_rules()["gd_laptop_healthcheck"]["condition"].split())
    assert cond == ("((container.image.repository = gdlaptop-laptop or container.name = gd-laptop"
                    " or container.name endswith _gd-laptop)"
                    " and proc.exepath in (/bin/sh, /usr/bin/sh, /bin/dash, /usr/bin/dash)"
                    f' and proc.cmdline = "sh -c {_health_cmd()}")')


@pytest.mark.parametrize("state,healthy", [("status='connected'", True), ("status='disconnected'", False),
                                           ("status='connecting'", False), ("status='pending'", False)])
def test_health_regex(state, healthy):
    args = shlex.split(_health_cmd())
    pattern = args[args.index("-q") + 1]
    assert bool(re.search(pattern, state)) is healthy


def test_shell_rule_uses_the_exemption():
    assert "not gd_laptop_healthcheck" in _rules()["gd_shell_in_container"]["condition"]
