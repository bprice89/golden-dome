"""Policy gate: what may even be proposed. Exact lab names, lab IPs only, pids the sensors saw."""
from pathlib import Path

import pytest
import yaml

from gd.actions import policy, store
from gd.actions.store import Proposal
from gd.pipeline.ingest import ingest_findings
from helpers import case_of, falco

pytestmark = pytest.mark.core
ROOT = Path(__file__).resolve().parents[2]


def _case(conn, settings, **kw):
    (aid,) = ingest_findings(conn, [(falco("gd-dvwa", **kw), {})], settings)
    return case_of(conn, aid)


def _p(kind="isolate_container", target="gd-dvwa", **kw):
    return Proposal(kind=kind, target=target, rationale="r", **kw)


@pytest.mark.parametrize("target", ["GD-DVWA", "gd-dvwa ", " gd-dvwa", "gd-wazuh-manager", "gd-dvwa; rm -rf /",
                                    "gd-lab-vm", "gd-executor", ""])
def test_target_must_be_exact_lab_name(conn, settings, target):
    assert policy.check(conn, _case(conn, settings), _p(target=target))


def test_lab_target_allowed(conn, settings):
    assert policy.check(conn, _case(conn, settings), _p()) is None


@pytest.mark.parametrize("ip", ["172.20.0.1", "172.20.0.0", "172.20.255.255", "10.0.0.5", "127.0.0.1",
                                "not-an-ip", "172.20.0.3/32", "::1", None])
def test_block_ip_rejects(conn, settings, ip):
    assert policy.check(conn, _case(conn, settings), _p(kind="block_ip", ip=ip))


def test_block_ip_allowed_inside_a_lab_subnet(conn, settings):
    assert policy.check(conn, _case(conn, settings), _p(kind="block_ip", ip="172.20.0.3")) is None


def test_fields_only_for_kinds_that_use_them(conn, settings):
    c = _case(conn, settings)
    assert policy.check(conn, c, _p(ip="172.20.0.3"))
    assert policy.check(conn, c, _p(pid=4242))


def test_kill_needs_pid_seen_in_case(conn, settings):
    c = _case(conn, settings, pid=4242)
    assert policy.check(conn, c, _p(kind="kill_process", pid=4242)) is None
    assert policy.check(conn, c, _p(kind="kill_process", target="gd-ssh", pid=4242))  # seen, but on dvwa
    assert policy.check(conn, c, _p(kind="kill_process", pid=999))
    assert policy.check(conn, c, _p(kind="kill_process", pid=1))
    assert policy.check(conn, c, _p(kind="kill_process"))


def test_pid_from_another_case_does_not_count(conn, settings):
    other = _case(conn, settings, pid=4242)
    conn.execute("UPDATE cases SET status = 'closed' WHERE id = %s", (other,))
    c = _case(conn, settings, minutes=200)
    assert c != other and policy.check(conn, c, _p(kind="kill_process", pid=4242))


def test_duplicate_open_action_rejected(conn, settings):
    c = _case(conn, settings)
    a = store.add(conn, c, _p(), "agent", None, actor="r")
    assert policy.check(conn, c, _p())
    store.reject(conn, a, "no", actor="x")
    assert policy.check(conn, c, _p()) is None


def _pinned_nets(f):
    nets = yaml.safe_load((ROOT / f).read_text())["networks"]
    return {n["name"]: (n["ipam"]["config"][0]["subnet"], n["ipam"]["config"][0]["gateway"])
            for n in nets.values() if not n.get("external") and n["name"] != "gd-laptop-mgmt"}


def test_subnets_match_compose():
    # The lab's networks plus the S6 laptop's LAN (gd-corp). Not gd-laptop-mgmt: isolation must leave it up.
    assert {**_pinned_nets("lab/compose/lab.yml"), **_pinned_nets("lab/compose/laptop.yml")} == policy.LAB_SUBNETS


def test_containers_match_compose():
    # Lab boxes plus the S6 laptop. The laptop's Wazuh relay is plumbing, not something to contain.
    names = set()
    for f in ("lab/compose/lab.yml", "lab/compose/laptop.yml"):
        names |= {s["container_name"] for s in yaml.safe_load((ROOT / f).read_text())["services"].values()}
    assert names - {"gd-wazuh-relay"} == policy.LAB_CONTAINERS


def test_laptop_actions_allowed(conn, settings):
    c = _case(conn, settings)
    assert policy.check(conn, c, _p(target="gd-laptop")) is None
    assert policy.check(conn, c, _p(kind="block_ip", target="gd-ssh", ip="172.21.250.10")) is None
    for ip in ("172.21.0.1", "172.21.0.0", "172.21.255.255", "172.22.0.2"):  # gateway, net, bcast, relay
        assert policy.check(conn, c, _p(kind="block_ip", target="gd-ssh", ip=ip)), ip
