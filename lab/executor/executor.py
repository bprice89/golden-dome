"""Golden Dome lab executor: the only component that changes the lab. Stdlib only.

Accepts HMAC-signed requests for four fixed actions (and their undo) on lab containers, re-checking
its own allowlist whatever the request says. Listens on 127.0.0.1 in the VM's host network.
"""
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote

# Must match gd/actions/policy.py and lab/compose/lab.yml (tests check both).
LAB_CONTAINERS = frozenset({"gd-kali", "gd-dvwa", "gd-dvwa-db", "gd-juice", "gd-cve", "gd-ssh", "gd-redis",
                            "gd-postgres", "gd-laptop"})
LAB_SUBNETS = {"gd-attacker": ("172.19.0.0/16", "172.19.0.1"), "gd-dmz": ("172.20.0.0/16", "172.20.0.1"),
               "gd-internal": ("172.18.0.0/16", "172.18.0.1"), "gd-corp": ("172.21.0.0/16", "172.21.0.1")}
# Lab plumbing that block_ip must never hit: the S6 laptop's Wazuh relay (lab/compose/laptop.yml).
RESERVED_IPS = frozenset({"172.21.250.2"})
KINDS = ("isolate_container", "pause_container", "block_ip", "kill_process")
SKEW_S = 30
MAX_TTL_S = 60
MAX_BODY = 64 * 1024


class NotFound(Exception):
    pass


class Refused(Exception):
    """A request the executor won't run (bad input); answered with 400."""


class DockerError(Exception):
    pass


class Busy(Exception):
    pass


class PartialFailure(Exception):
    """An action failed after changing part of the lab; `result` says what it changed (for Undo)."""

    def __init__(self, msg: str, result: dict):
        super().__init__(msg)
        self.result = result


class MemoryState:
    """What each action changed, by action id. Tests use this; the server uses FileState."""

    def __init__(self):
        self.d: dict[str, dict] = {}

    def get(self, aid: int) -> dict | None:
        return self.d.get(str(aid))

    def put(self, aid: int, v: dict) -> None:
        self.d[str(aid)] = v


class FileState(MemoryState):
    """Same, kept in a JSON file so a restart can still undo what an earlier run changed."""

    def __init__(self, path: str):
        super().__init__()
        self.path = path
        try:
            with open(path) as f:
                self.d = json.load(f)  # corrupt: raise, never start with every undo silently forgotten
        except FileNotFoundError:
            self.d = {}
        if not isinstance(self.d, dict):
            raise ValueError(f"{path}: not a JSON object")

    def put(self, aid: int, v: dict) -> None:
        super().put(aid, v)
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.d, f)
            f.flush()
            os.fsync(f.fileno())  # survive a VM crash: the record is what Undo restores from
        os.replace(tmp, self.path)


class _UnixConn(http.client.HTTPConnection):
    def __init__(self, path: str):
        super().__init__("localhost", timeout=10)
        self._path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(10)
        self.sock.connect(self._path)


class Docker:
    """The few Docker Engine API calls the actions need, over the unix socket."""

    def __init__(self, sock: str = "/var/run/docker.sock"):
        self.sock = sock

    def _call(self, method: str, path: str, body: dict | None = None) -> dict:
        conn = _UnixConn(self.sock)
        try:
            data = json.dumps(body).encode() if body is not None else None
            conn.request(method, path, body=data, headers={"Content-Type": "application/json"} if data else {})
            r = conn.getresponse()
            raw = r.read()
        finally:
            conn.close()
        out = json.loads(raw) if raw else {}
        if r.status == 404:
            raise NotFound(out.get("message", "not found"))
        if r.status >= 300:
            raise DockerError(out.get("message", f"docker {r.status}"))
        return out

    def inspect(self, name: str) -> dict:
        return self._call("GET", f"/containers/{quote(name)}/json")

    def disconnect(self, net: str, name: str) -> None:
        self._call("POST", f"/networks/{quote(net)}/disconnect", {"Container": name})

    def connect(self, net: str, name: str, ip: str | None = None) -> None:
        body: dict = {"Container": name}
        if ip:  # reconnect at the old address: fixed IPs (the S6 laptop's) are pinned by routes and scoring
            body["EndpointConfig"] = {"IPAMConfig": {"IPv4Address": ip}}
        self._call("POST", f"/networks/{quote(net)}/connect", body)

    def pause(self, name: str) -> None:
        self._call("POST", f"/containers/{quote(name)}/pause")

    def unpause(self, name: str) -> None:
        self._call("POST", f"/containers/{quote(name)}/unpause")


def _lab_ip(ip) -> str:
    try:
        addr = ipaddress.IPv4Address(ip if isinstance(ip, str) else "")
    except ValueError:
        raise Refused(f"not an IPv4 address: {ip!r}")
    if str(addr) in RESERVED_IPS:
        raise Refused(f"{ip} is lab plumbing (reserved)")
    for cidr, gw in LAB_SUBNETS.values():
        net = ipaddress.IPv4Network(cidr)
        if addr in net and addr not in (net.network_address, net.broadcast_address, ipaddress.IPv4Address(gw)):
            return str(addr)
    raise Refused(f"{ip} is not a lab host address")


class Executor:
    def __init__(self, docker, run_cmd, read_cgroup, kill, key: bytes, now=time.time, state=None):
        self.docker, self.run_cmd, self.read_cgroup, self.kill = docker, run_cmd, read_cgroup, kill
        self.key, self.now = key, now
        self.state = state if state is not None else MemoryState()
        self.nonces: dict[str, float] = {}
        self.lock = threading.Lock()  # one action at a time: nonce bookkeeping and lab changes don't interleave
        self.lock_wait_s = 5.0  # busy -> 503 at once, so a queued request can't act after its client gave up

    def handle(self, body: bytes, signature: str) -> tuple[int, dict]:
        want = hmac.new(self.key, body, hashlib.sha256).hexdigest()
        if not isinstance(signature, str) or not hmac.compare_digest(want, signature):
            return 401, {"ok": False, "error": "bad signature"}
        try:
            req = json.loads(body)
            if not isinstance(req, dict):
                raise ValueError
            if not self.lock.acquire(timeout=self.lock_wait_s):
                raise Busy("executor busy with another action; try again")
            try:
                return 200, {"ok": True, "result": self._run(req)}
            finally:
                self.lock.release()
        except Busy as e:
            return 503, {"ok": False, "error": str(e)}
        except PartialFailure as e:
            return 500, {"ok": False, "error": str(e), "result": e.result}
        except (ValueError, Refused) as e:
            return 400, {"ok": False, "error": str(e) or "bad request"}
        except NotFound as e:
            return 404, {"ok": False, "error": str(e)}
        except Exception as e:  # docker or iptables failure: report, don't crash the server
            return 500, {"ok": False, "error": f"{type(e).__name__}: {e}"}

    def _fresh(self, req: dict) -> None:
        now, exp, nonce = self.now(), req.get("expires_at"), req.get("nonce")
        if not isinstance(exp, (int, float)) or exp < now - SKEW_S or exp > now + MAX_TTL_S + SKEW_S:
            raise Refused("request expired or not yet valid")
        if not isinstance(nonce, str) or not nonce:
            raise Refused("nonce required")
        self.nonces = {n: t for n, t in self.nonces.items() if t >= now - SKEW_S}
        if nonce in self.nonces:
            raise Refused("nonce already used")
        self.nonces[nonce] = exp

    def _run(self, req: dict) -> dict:
        self._fresh(req)
        kind, op, target = req.get("kind"), req.get("op"), req.get("target")
        params = req.get("params") if isinstance(req.get("params"), dict) else {}
        if kind not in KINDS or op not in ("do", "undo"):
            raise Refused(f"unknown action {kind!r}/{op!r}")
        if target not in LAB_CONTAINERS:
            raise Refused(f"{target!r} is not a lab container")
        aid = req.get("action_id")
        if not isinstance(aid, int) or isinstance(aid, bool):
            raise Refused("action_id must be an integer")
        return getattr(self, f"_{op}_{kind}")(target, params, aid)

    def _lab_nets(self, target: str) -> set[str]:
        return set(self.docker.inspect(target)["NetworkSettings"]["Networks"]) & set(LAB_SUBNETS)

    def _do_isolate_container(self, target, params, aid):
        # Retry-safe: networks cut by an earlier (failed or unanswered) attempt stay on the record.
        prev = self.state.get(aid) or {}
        done = set(prev.get("networks") or [])
        ips = dict(prev.get("ips") or {})  # pinned addresses only, so undo reconnects there (dynamic ones may be taken)
        info = self.docker.inspect(target)["NetworkSettings"]["Networks"]  # a missing container is a 404
        nets = sorted(set(info) & set(LAB_SUBNETS))
        try:
            for n in nets:
                # Record before acting: a call that times out after docker did it must still be undone.
                done.add(n)
                pinned = (info[n].get("IPAMConfig") or {}).get("IPv4Address")
                if pinned:
                    ips[n] = pinned
                self.state.put(aid, {"target": target, "networks": sorted(done), "ips": ips})
                self.docker.disconnect(n, target)
        except Exception as e:
            self.state.put(aid, {"target": target, "networks": sorted(done), "ips": ips})
            raise PartialFailure(f"{type(e).__name__}: {e}", {"networks": sorted(done)})
        self.state.put(aid, {"target": target, "networks": sorted(done), "ips": ips})
        return {"networks": sorted(done)}

    def _undo_isolate_container(self, target, params, aid):
        # Reconnect only what this executor recorded disconnecting for this action, never what the request says.
        rec = self.state.get(aid) or {}
        if rec.get("target") != target:
            raise Refused(f"no record of what action {aid} changed on {target}; reconnect it by hand")
        want = [n for n in rec.get("networks") or [] if n in LAB_SUBNETS]
        have = self._lab_nets(target)
        todo = [n for n in want if n not in have]
        ips = rec.get("ips") or {}
        for n in todo:
            self.docker.connect(n, target, ips.get(n))
        return {"reconnected": todo}

    def _paused(self, target: str) -> bool:
        return bool((self.docker.inspect(target).get("State") or {}).get("Paused"))

    def _do_pause_container(self, target, params, aid):
        if not self._paused(target):  # already paused (a retry) counts as done
            self.docker.pause(target)
        return {}

    def _undo_pause_container(self, target, params, aid):
        if self._paused(target):  # already running (e.g. after a restart) counts as done
            self.docker.unpause(target)
        return {}

    def _rules(self, ip: str, aid: int) -> list[list[str]]:
        tag = f"gd-action-{aid}"
        return [[flag, ip, "-m", "comment", "--comment", tag, "-j", "DROP"] for flag in ("-s", "-d")]

    def _do_block_ip(self, target, params, aid):
        ip = _lab_ip(params.get("ip"))
        for spec in self._rules(ip, aid):
            if self.run_cmd(["iptables", "-I", "DOCKER-USER", *spec]) != 0:
                raise DockerError("iptables insert failed")
        return {"rule": f"gd-action-{aid}", "ip": ip}

    def _undo_block_ip(self, target, params, aid):
        ip = _lab_ip(params.get("ip"))
        removed = 0
        for spec in self._rules(ip, aid):
            while self.run_cmd(["iptables", "-C", "DOCKER-USER", *spec]) == 0:  # gone already = done
                if self.run_cmd(["iptables", "-D", "DOCKER-USER", *spec]) != 0:
                    raise DockerError("iptables delete failed")
                removed += 1
        return {"removed": removed}

    def _do_kill_process(self, target, params, aid):
        pid = params.get("pid")
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1:
            raise Refused("pid must be an integer above 1")
        cid = self.docker.inspect(target)["Id"]
        if not cid or cid not in self.read_cgroup(pid):
            raise Refused(f"pid {pid} does not belong to {target}")
        self.kill(pid)
        return {"pid": pid}

    def _undo_kill_process(self, target, params, aid):
        raise Refused("kill_process cannot be undone")


def _run_cmd(argv: list[str]) -> int:
    return subprocess.run(argv, capture_output=True, timeout=10).returncode


def _read_cgroup(pid: int) -> str:
    try:
        with open(f"/proc/{pid}/cgroup") as f:
            return f.read()
    except OSError:
        return ""


def _kill(pid: int) -> None:
    os.kill(pid, signal.SIGKILL)


def serve(executor: Executor, host: str = "127.0.0.1", port: int = 8902) -> None:
    class H(BaseHTTPRequestHandler):
        def _send(self, code: int, out: dict):
            data = json.dumps(out).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self._send(200, {"ok": True}) if self.path == "/health" else self._send(404, {"ok": False})

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            if self.path != "/action" or not 0 < n <= MAX_BODY:
                return self._send(400, {"ok": False, "error": "bad request"})
            code, out = executor.handle(self.rfile.read(n), self.headers.get("X-GD-Signature", ""))
            print(json.dumps({"code": code, **out}), flush=True)  # docker logs = the executor's own record
            self._send(code, out)

        def log_message(self, *a):
            pass

    ThreadingHTTPServer((host, port), H).serve_forever()


def main() -> None:
    key = open(os.environ.get("GD_EXECUTOR_KEY_FILE", "/run/gd-executor/key"), "rb").read().strip()
    if len(key) < 32:
        sys.exit("executor key missing or shorter than 32 bytes")
    state = FileState(os.environ.get("GD_EXECUTOR_STATE", "/var/lib/gd-executor/state.json"))
    serve(Executor(Docker(), _run_cmd, _read_cgroup, _kill, key, state=state))


if __name__ == "__main__":
    main()
