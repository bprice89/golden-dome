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

    def _get(self, name):
        if name not in self.c:
            raise ex.NotFound(f"No such container: {name}")
        return self.c[name]

    def inspect(self, name):
        c = self._get(name)
        return {"Id": c["Id"], "State": {"Paused": c["paused"]}, "NetworkSettings": {"Networks": {n: {} for n in c["nets"]}}}

    def disconnect(self, net, name):
        if net in self.fail_disconnect:
            self.fail_disconnect.discard(net)
            raise ex.DockerError(f"failed to disconnect {name} from {net}")
        self._get(name)["nets"].discard(net)
        self.calls.append(("disconnect", net, name))

    def connect(self, net, name):
        self._get(name)["nets"].add(net)
        self.calls.append(("connect", net, name))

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
    assert code == 500 and not out["ok"] and out["result"]["networks"] == ["gd-attacker"]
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
    assert code == 200 and box.docker.c["gd-ssh"]["nets"] == {"gd-internal"}  # never isolated: nothing added


def test_pause_and_unpause_are_idempotent(box):
    assert box.send(req(kind="pause_container"))[0] == 200
    assert box.send(req(kind="pause_container"))[0] == 200  # retry: already paused is success
    assert box.send(req(kind="pause_container", op="undo"))[0] == 200
    assert box.send(req(kind="pause_container", op="undo"))[0] == 200  # already running is success
    assert box.docker.calls == [("pause", "gd-dvwa"), ("unpause", "gd-dvwa")]
