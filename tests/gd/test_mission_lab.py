import subprocess

import pytest

from gd.mission.lab import LabInspector, LabUnavailable

PS = "gd-kali|running|Up 2 hours\ngd-dvwa|exited|Exited (0) 3 minutes ago\n"
NET = {"gd-attacker": "gd-kali|172.18.0.9\ngd-dvwa|172.18.0.5\n", "gd-dmz": "gd-dvwa|172.20.0.3\n",
       "gd-internal": "gd-dvwa|172.19.0.5\ngd-ssh|172.19.0.7\n", "gd-corp": "gd-laptop|172.21.250.10\n"}


def fake_runner(calls):
    def run(cmd: str) -> str:
        calls.append(cmd)
        return PS if cmd == "ps" else NET[cmd.split()[1]]
    return run


def test_ps_parsed():
    lab = LabInspector(runner=fake_runner([]))
    assert lab.ps() == {"gd-kali": {"state": "running", "status": "Up 2 hours"},
                        "gd-dvwa": {"state": "exited", "status": "Exited (0) 3 minutes ago"}}


def test_ips_across_lab_networks():
    calls = []
    ips = LabInspector(runner=fake_runner(calls)).ips()
    assert ips == {"172.18.0.9": "gd-kali", "172.18.0.5": "gd-dvwa", "172.20.0.3": "gd-dvwa",
                   "172.19.0.5": "gd-dvwa", "172.19.0.7": "gd-ssh", "172.21.250.10": "gd-laptop"}
    assert sorted(calls) == ["net gd-attacker", "net gd-corp", "net gd-dmz", "net gd-internal"]


def test_results_cached():
    calls = []
    lab = LabInspector(runner=fake_runner(calls))
    lab.ps(), lab.ps(), lab.ips(), lab.ips()
    assert len(calls) == 5  # 1 ps + 4 nets


def test_ssh_failure_is_lab_unavailable(monkeypatch):
    def boom(*a, **k):
        raise subprocess.TimeoutExpired("ssh", 10)
    monkeypatch.setattr(subprocess, "run", boom)
    with pytest.raises(LabUnavailable):
        LabInspector(port=1).ps()


def test_ssh_args_pin_user_key_and_batch_mode(tmp_path):
    args = LabInspector(port=50496, key=tmp_path / "k").ssh_args("ps")
    assert args[0] == "ssh" and "gd-inspect@127.0.0.1" in args and args[-1] == "ps"
    assert {"-o", "BatchMode=yes"} <= set(args) and str(tmp_path / "k") in args and "50496" in args


def test_cache_expires(monkeypatch):
    import gd.mission.lab as labmod
    now = [1000.0]
    monkeypatch.setattr(labmod.time, "monotonic", lambda: now[0])
    calls = []
    lab = LabInspector(runner=fake_runner(calls))
    lab.ps(), lab.ips()
    now[0] += 5          # past ps TTL (4 s), inside addresses TTL (60 s)
    lab.ps(), lab.ips()
    assert calls.count("ps") == 2 and len(calls) == 6
    now[0] += 61
    lab.ips()
    assert len(calls) == 10


def _fake_run(results):
    def run(args, **kw):
        out = results.pop(0)
        return subprocess.CompletedProcess(args, out[0], stdout=out[1], stderr=out[2])
    return run


def test_ssh_error_is_lab_unavailable_with_message(monkeypatch):
    monkeypatch.setattr(subprocess, "run", _fake_run([(255, "", "Connection refused")]))
    with pytest.raises(LabUnavailable, match="Connection refused"):
        LabInspector(port=1).ps()


@pytest.mark.parametrize("out", ["0", "", "nope"])
def test_vm_not_running(monkeypatch, out):
    monkeypatch.setattr(subprocess, "run", _fake_run([(0, out, "")]))
    with pytest.raises(LabUnavailable, match="not running"):
        LabInspector().ps()


def test_port_looked_up_again_after_connection_failure(monkeypatch):
    # Lima picks a new SSH port when the VM restarts; a stale port must not break the dashboard for good.
    monkeypatch.setattr(subprocess, "run", _fake_run([(0, "5001", ""), (255, "", "Connection refused"),
                                                      (0, "5002", ""), (0, PS, "")]))
    import gd.mission.lab as labmod
    now = [1000.0]
    monkeypatch.setattr(labmod.time, "monotonic", lambda: now[0])
    lab = LabInspector()
    with pytest.raises(LabUnavailable):
        lab.ps()
    now[0] += labmod.FAIL_TTL + 1  # failure remembered briefly, then retried
    assert "gd-kali" in lab.ps() and lab.ssh_args("ps")[4] == "5002"


def test_failure_cached_briefly():
    # A hung VM must not cost a 10 s ssh attempt on every poll.
    n = []

    def runner(cmd):
        n.append(cmd)
        raise LabUnavailable("timeout")
    lab = LabInspector(runner=runner)
    for _ in range(3):
        with pytest.raises(LabUnavailable):
            lab.ps()
    assert len(n) == 1
