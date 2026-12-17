"""Lab executor (runs in the VM): signed requests only, its own allowlist, four actions and undo."""
import hashlib
import hmac
import importlib.util
import json
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[2] / "lab" / "executor" / "executor.py"
spec = importlib.util.spec_from_file_location("gd_executor", SRC)
ex = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ex)

KEY = b"k" * 32
NOW = 1_800_000_000.0


class FakeDocker:
    def __init__(self):
        self.c = {"gd-dvwa": {"Id": "abc123" + "0" * 58, "nets": {"gd-attacker", "gd-dmz", "gd-internal", "bridge"},
                              "paused": False},
                  "gd-ssh": {"Id": "def456" + "0" * 58, "nets": {"gd-internal"}, "paused": False}}
        self.calls = []
        self.fail_disconnect = set()  # networks whose next disconnect fails, like a docker daemon error
        self.slow_disconnect = set()  # networks whose disconnect happens but the call still times out

    def _get(self, name):
        if name not in self.c:
            raise ex.NotFound(f"No such container: {name}")
        return self.c[name]

    def inspect(self, name):
        c = self._get(name)
        ips, pinned = c.get("ips", {}), c.get("pinned", {})
        return {"Id": c["Id"], "State": {"Paused": c["paused"]},
                "NetworkSettings": {"Networks": {
                    n: {"IPAddress": ips.get(n, ""), "IPAMConfig": {"IPv4Address": pinned[n]} if n in pinned else None}
                    for n in c["nets"]}}}

    def disconnect(self, net, name):
        if net in self.slow_disconnect:
            self.slow_disconnect.discard(net)
            self._get(name)["nets"].discard(net)
            raise TimeoutError("timed out")
        if net in self.fail_disconnect:
            self.fail_disconnect.discard(net)
            raise ex.DockerError(f"failed to disconnect {name} from {net}")
        self._get(name)["nets"].discard(net)
        self.calls.append(("disconnect", net, name))

    def connect(self, net, name, ip=None):
        self._get(name)["nets"].add(net)
        held = {c.get("ips", {}).get(net) for n, c in self.c.items() if n != name and net in c["nets"]}
        if ip and ip in held:  # real docker refuses an address another endpoint holds
            raise ex.DockerError(f"Address already in use: {ip}")
        self._get(name)["nets"].add(net)
        self.calls.append(("connect", net, name, ip))

    def pause(self, name):  # real docker refuses to pause a paused container
        c = self._get(name)
        if c["paused"]:
            raise ex.DockerError(f"container {name} is already paused")
        c["paused"] = True
        self.calls.append(("pause", name))

    def unpause(self, name):
        c = self._get(name)
        if not c["paused"]:
            raise ex.DockerError(f"container {name} is not paused")
        c["paused"] = False
        self.calls.append(("unpause", name))


class Box:
    def __init__(self):
        self.docker, self.cmds, self.killed, self.rules = FakeDocker(), [], [], set()
        self.cgroup = {4242: "0::/system.slice/docker-abc123" + "0" * 58 + ".scope\n"}
        self.ex = ex.Executor(self.docker, self.run, lambda pid: self.cgroup.get(pid, ""), self.killed.append,
                              KEY, now=lambda: NOW)

    def run(self, argv):
        self.cmds.append(argv)
        spec = tuple(argv[3:])
        if argv[1] == "-C":
            return 0 if spec in self.rules else 1
        if argv[1] == "-I":
            self.rules.add(spec)
        if argv[1] == "-D":
            self.rules.discard(spec)
        return 0

    def send(self, body: dict, key=KEY, sig=None):
        raw = json.dumps(body).encode()
        return self.ex.handle(raw, hmac.new(key, raw, hashlib.sha256).hexdigest() if sig is None else sig)


_n = iter(range(10**6))


def req(kind="isolate_container", target="gd-dvwa", op="do", params=None, aid=7, **kw):
    return {"action_id": aid, "op": op, "kind": kind, "target": target, "params": params or {},
            "nonce": f"n{next(_n)}", "expires_at": NOW + 60, **kw}


@pytest.fixture
def box():
    return Box()


def test_bad_signature_401(box):
    assert box.send(req(), key=b"x" * 32)[0] == 401
    assert box.send(req(), sig="")[0] == 401
    assert box.docker.calls == []


def test_expired_and_replayed_rejected(box):
    assert box.send(req(expires_at=NOW - 31))[0] == 400
    assert box.send(req(expires_at=NOW + 200))[0] == 400  # too far ahead
    r = req()
    assert box.send(r)[0] == 200
    assert box.send(r)[0] == 400  # same nonce again


@pytest.mark.parametrize("target", ["gd-wazuh-manager", "gd-executor", "GD-DVWA", "gd-dvwa "])
def test_target_outside_allowlist_400_even_if_signed(box, target):
    code, out = box.send(req(target=target))
    assert code == 400 and not out["ok"] and box.docker.calls == []


def test_unknown_kind_or_op_400(box):
    assert box.send(req(kind="rm_rf"))[0] == 400
    assert box.send(req(op="redo"))[0] == 400


def test_isolate_records_and_undo_restores_networks(box):
    code, out = box.send(req())
    assert code == 200 and sorted(out["result"]["networks"]) == ["gd-attacker", "gd-dmz", "gd-internal"]
    assert box.docker.c["gd-dvwa"]["nets"] == {"bridge"}  # non-lab networks untouched
    code, out = box.send(req(op="undo", params={"networks": out["result"]["networks"]}))
    assert code == 200 and box.docker.c["gd-dvwa"]["nets"] == {"bridge", "gd-attacker", "gd-dmz", "gd-internal"}


def test_undo_isolate_idempotent_and_only_lab_networks(box):
    box.send(req())
    box.send(req(op="undo"))
    before = list(box.docker.calls)
    code, out = box.send(req(op="undo", params={"networks": ["gd-dmz", "gd-wazuh", "host"]}))
    assert code == 200 and out["result"]["reconnected"] == [] and box.docker.calls == before


def test_undo_missing_container_404(box):
    box.send(req())  # isolated and recorded, then the container is removed
    del box.docker.c["gd-dvwa"]
    code, out = box.send(req(op="undo", params={"networks": ["gd-dmz"]}))
    assert code == 404 and "No such container" in out["error"]


def test_pause_unpause(box):
    assert box.send(req(kind="pause_container"))[0] == 200
    assert box.send(req(kind="pause_container", op="undo"))[0] == 200
    assert box.docker.calls == [("pause", "gd-dvwa"), ("unpause", "gd-dvwa")]


def test_block_ip_adds_and_removes_tagged_rules(box):
    code, out = box.send(req(kind="block_ip", params={"ip": "172.20.0.9"}, aid=12))
    assert code == 200 and out["result"]["rule"] == "gd-action-12"
    inserts = [c for c in box.cmds if c[1] == "-I"]
    assert inserts == [["iptables", "-I", "DOCKER-USER", "-s", "172.20.0.9", "-m", "comment", "--comment",
                        "gd-action-12", "-j", "DROP"],
                       ["iptables", "-I", "DOCKER-USER", "-d", "172.20.0.9", "-m", "comment", "--comment",
                        "gd-action-12", "-j", "DROP"]]
    assert box.send(req(kind="block_ip", op="undo", params={"ip": "172.20.0.9"}, aid=12))[0] == 200
    assert box.rules == set()
    assert box.send(req(kind="block_ip", op="undo", params={"ip": "172.20.0.9"}, aid=12))[0] == 200  # idempotent


@pytest.mark.parametrize("ip", ["172.20.0.1", "10.0.0.1", "127.0.0.1", "x"])
def test_block_ip_outside_lab_400(box, ip):
    assert box.send(req(kind="block_ip", params={"ip": ip}))[0] == 400 and box.cmds == []


def test_kill_checks_cgroup(box):
    assert box.send(req(kind="kill_process", target="gd-ssh", params={"pid": 4242}))[0] == 400
    assert box.send(req(kind="kill_process", params={"pid": 999}))[0] == 400
    assert box.send(req(kind="kill_process", params={"pid": 1}))[0] == 400
    assert box.killed == []
    code, out = box.send(req(kind="kill_process", params={"pid": 4242}))
    assert code == 200 and box.killed == [4242] and out["result"] == {"pid": 4242}


def test_kill_has_no_undo(box):
    assert box.send(req(kind="kill_process", op="undo", params={"pid": 4242}))[0] == 400


def test_bad_json_400(box):
    raw = b"not json"
    assert box.ex.handle(raw, hmac.new(KEY, raw, hashlib.sha256).hexdigest())[0] == 400


def test_lists_match_gate():
    from gd.actions import policy
    assert ex.LAB_CONTAINERS == policy.LAB_CONTAINERS and ex.LAB_SUBNETS == policy.LAB_SUBNETS


def test_partial_isolate_failure_reports_what_changed_and_retry_completes(box):
    box.docker.fail_disconnect = {"gd-dmz"}
    code, out = box.send(req())
    # gd-dmz is on the record even though its disconnect failed: recorded before acting, and undo only
    # reconnects what the container is actually missing, so over-recording is safe; under-recording is not.
    assert code == 500 and not out["ok"] and out["result"]["networks"] == ["gd-attacker", "gd-dmz"]
    code, out = box.send(req())  # Retry
    assert code == 200 and out["result"]["networks"] == ["gd-attacker", "gd-dmz", "gd-internal"]
    assert box.send(req(op="undo"))[0] == 200  # no params: the executor remembers what it changed
    assert box.docker.c["gd-dvwa"]["nets"] == {"bridge", "gd-attacker", "gd-dmz", "gd-internal"}


def test_retry_after_lost_response_keeps_networks(box):
    assert box.send(req())[0] == 200  # executed, but the client never saw the answer
    code, out = box.send(req())
    assert code == 200 and out["result"]["networks"] == ["gd-attacker", "gd-dmz", "gd-internal"]


def test_undo_reconnects_only_what_it_disconnected(box):
    box.send(req())
    box.send(req(op="undo", params={"networks": ["gd-attacker", "gd-dmz", "gd-internal"]}))
    box.docker.c["gd-ssh"]["nets"] = {"gd-internal"}
    code, out = box.send(req(target="gd-ssh", op="undo", aid=99, params={"networks": ["gd-attacker"]}))
    assert code != 200 and box.docker.c["gd-ssh"]["nets"] == {"gd-internal"}  # never isolated: nothing added


def test_pause_and_unpause_are_idempotent(box):
    assert box.send(req(kind="pause_container"))[0] == 200
    assert box.send(req(kind="pause_container"))[0] == 200  # retry: already paused is success
    assert box.send(req(kind="pause_container", op="undo"))[0] == 200
    assert box.send(req(kind="pause_container", op="undo"))[0] == 200  # already running is success
    assert box.docker.calls == [("pause", "gd-dvwa"), ("unpause", "gd-dvwa")]


def test_disconnect_that_times_out_but_happened_is_still_restored(box):
    box.docker.slow_disconnect = {"gd-dmz"}
    assert box.send(req())[0] == 500
    assert box.send(req())[0] == 200  # Retry: docker no longer lists gd-dmz, but the record does
    assert box.send(req(op="undo"))[0] == 200
    assert box.docker.c["gd-dvwa"]["nets"] == {"bridge", "gd-attacker", "gd-dmz", "gd-internal"}


def test_undo_isolate_without_a_record_is_an_error_not_success(box):
    # e.g. the state file was lost: claiming "undone" would leave dvwa cut off while the board says restored
    code, out = box.send(req(op="undo"))
    assert code != 200 and not out["ok"] and "no record" in out["error"]


def test_isolate_missing_container_404(box):
    assert box.send(req(target="gd-juice"))[0] == 404


def test_busy_executor_answers_503_without_acting(box):
    box.ex.lock_wait_s = 0.05
    with box.ex.lock:
        code, out = box.send(req())
    assert code == 503 and not out["ok"] and box.docker.c["gd-dvwa"]["nets"] >= {"gd-dmz"}


def test_file_state_survives_restart(tmp_path):
    f = str(tmp_path / "state.json")
    ex.FileState(f).put(7, {"target": "gd-dvwa", "networks": ["gd-dmz"]})
    assert ex.FileState(f).get(7) == {"target": "gd-dvwa", "networks": ["gd-dmz"]}
    assert not (tmp_path / "state.json.tmp").exists()


def test_file_state_missing_is_empty_but_corrupt_refuses_to_start(tmp_path):
    assert ex.FileState(str(tmp_path / "none.json")).get(1) is None
    bad = tmp_path / "bad.json"
    bad.write_text('{"7": {"targ')
    with pytest.raises(ValueError):
        ex.FileState(str(bad))


def test_undo_isolate_reconnects_with_the_same_ip(box):
    # The laptop's fixed IP is what the S6 hop and scorer pin; a fresh dynamic IP would break both.
    ips = {"gd-corp": "172.21.250.10", "gd-attacker": "172.19.250.10"}
    box.docker.c["gd-laptop"] = {"Id": "fed789" + "0" * 58, "nets": {"gd-corp", "gd-attacker", "gd-laptop-mgmt"},
                                 "paused": False, "ips": ips, "pinned": dict(ips)}
    code, out = box.send(req(target="gd-laptop"))
    assert code == 200 and sorted(out["result"]["networks"]) == ["gd-attacker", "gd-corp"]
    # The agent's management link is not a lab network: isolation leaves it, like EDR isolation.
    assert box.docker.c["gd-laptop"]["nets"] == {"gd-laptop-mgmt"}
    code, _ = box.send(req(target="gd-laptop", op="undo"))
    assert code == 200
    assert ("connect", "gd-corp", "gd-laptop", "172.21.250.10") in box.docker.calls
    assert ("connect", "gd-attacker", "gd-laptop", "172.19.250.10") in box.docker.calls


def test_undo_isolate_dynamic_ip_reconnects_unpinned(box):
    # gd-ssh's IP is dynamic: once freed it may be taken, so undo must not pin it (that would fail forever).
    box.docker.c["gd-ssh"]["ips"] = {"gd-internal": "172.18.0.5"}
    assert box.send(req(target="gd-ssh"))[0] == 200
    box.docker.c["gd-redis"] = {"Id": "aaa" + "0" * 61, "nets": {"gd-internal"}, "paused": False,
                                "ips": {"gd-internal": "172.18.0.5"}}  # took the freed address
    code, out = box.send(req(target="gd-ssh", op="undo"))
    assert code == 200 and ("connect", "gd-internal", "gd-ssh", None) in box.docker.calls


def test_undo_isolate_old_record_without_ips(box):
    box.ex.state.put(7, {"target": "gd-dvwa", "networks": ["gd-dmz"]})  # written before ips were recorded
    box.docker.c["gd-dvwa"]["nets"].discard("gd-dmz")
    assert box.send(req(op="undo"))[0] == 200
    assert ("connect", "gd-dmz", "gd-dvwa", None) in box.docker.calls


def test_partial_isolate_retry_keeps_recorded_ips(box):
    ips = {"gd-corp": "172.21.250.10", "gd-attacker": "172.19.250.10"}
    box.docker.c["gd-laptop"] = {"Id": "fed789" + "0" * 58, "nets": {"gd-corp", "gd-attacker"}, "paused": False,
                                 "ips": ips, "pinned": dict(ips)}
    box.docker.fail_disconnect.add("gd-corp")  # gd-attacker goes first (sorted), then gd-corp fails
    assert box.send(req(target="gd-laptop"))[0] != 200
    assert box.send(req(target="gd-laptop"))[0] == 200  # retry: gd-attacker no longer in inspect
    assert box.send(req(target="gd-laptop", op="undo"))[0] == 200
    assert ("connect", "gd-attacker", "gd-laptop", "172.19.250.10") in box.docker.calls


@pytest.mark.parametrize("ip", ["172.22.0.2", "172.21.0.1", "172.21.255.255"])  # relay (mgmt net), gateway, bcast
def test_block_ip_refuses_relay_and_corp_gateway(box, ip):
    code, _ = box.send(req(kind="block_ip", target="gd-ssh", params={"ip": ip}, aid=13))
    assert code == 400
