"""Lab state via the VM's gd-inspect user, whose SSH key can only run `gd-lab-inspect ps|net <network>`."""
import subprocess
import time
from pathlib import Path
from typing import Callable

LAB_NETWORKS = ("gd-attacker", "gd-dmz", "gd-internal", "gd-corp")
# Lab nodes and the zone each is drawn in (its most exposed network; see lab/compose/lab.yml).
NODES = {"gd-kali": "attacker", "gd-dvwa": "dmz", "gd-juice": "dmz", "gd-waf": "dmz", "gd-cve": "dmz", "gd-dvwa-db": "dmz",
         "gd-ssh": "internal", "gd-redis": "internal", "gd-postgres": "internal", "gd-laptop": "corp"}
FAIL_TTL = 10  # seconds a lab failure is remembered
KEY = Path.home() / ".ssh" / "gd_lab_inspect"


class LabUnavailable(RuntimeError):
    pass


class LabInspector:
    def __init__(self, vm: str = "gd-lab", key: Path = KEY, port: int | None = None,
                 runner: Callable[[str], str] | None = None):
        self.vm, self.key, self._port_value, self._fixed_port = vm, key, port, port is not None
        self._runner = runner or self._ssh
        self._cache: dict[str, tuple[float, object]] = {}

    def _port(self) -> int:
        if self._port_value is None:
            out = subprocess.run(["limactl", "list", self.vm, "--format", "{{.SSHLocalPort}}"],
                                 capture_output=True, text=True, timeout=10).stdout.strip()
            if not out.isdigit() or out == "0":
                raise LabUnavailable(f"VM {self.vm} not running")
            self._port_value = int(out)
        return self._port_value

    def ssh_args(self, cmd: str) -> list[str]:
        known = self.key.with_name(self.key.name + "_known_hosts")
        return ["ssh", "-i", str(self.key), "-p", str(self._port()), "-o", "BatchMode=yes",
                "-o", "IdentitiesOnly=yes", "-o", f"UserKnownHostsFile={known}",
                "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=5",
                "gd-inspect@127.0.0.1", cmd]

    def _ssh(self, cmd: str) -> str:
        try:
            r = subprocess.run(self.ssh_args(cmd), capture_output=True, text=True, timeout=10)
        except (subprocess.TimeoutExpired, OSError) as e:
            raise LabUnavailable(type(e).__name__) from e
        if r.returncode == 255 and not self._fixed_port:
            self._port_value = None  # ssh-level failure: the VM may have restarted on a new port
        if r.returncode != 0:
            raise LabUnavailable(r.stderr.strip()[:200] or f"exit {r.returncode}")
        return r.stdout

    def _cached(self, key: str, ttl: float, fn):
        t, v = self._cache.get(key, (0.0, None))
        if v is None or time.monotonic() - t > (FAIL_TTL if isinstance(v, LabUnavailable) else ttl):
            try:
                v = fn()
            except LabUnavailable as e:
                v = e  # cached briefly: a hung VM must not cost a 10 s ssh attempt on every poll
            self._cache[key] = (time.monotonic(), v)
        if isinstance(v, LabUnavailable):
            raise LabUnavailable(str(v))  # fresh object: don't grow the cached one's traceback
        return v

    def ps(self) -> dict[str, dict]:
        """container name -> {state, status}"""
        def fetch():
            rows = (line.split("|", 2) for line in self._runner("ps").splitlines() if line.count("|") >= 2)
            return {n: {"state": s, "status": st} for n, s, st in rows}
        return self._cached("ps", 4, fetch)

    def addresses(self) -> dict[str, dict[str, str]]:
        """network -> {container name -> IPv4}"""
        def fetch():
            out: dict[str, dict[str, str]] = {}
            for net in LAB_NETWORKS:
                out[net] = {}
                for line in self._runner(f"net {net}").splitlines():
                    name, _, cidr = line.partition("|")
                    if cidr:
                        out[net][name] = cidr.split("/")[0]
            return out
        return self._cached("addresses", 60, fetch)

    def ips(self) -> dict[str, str]:
        """IPv4 -> container name, across the lab networks."""
        return {ip: n for net in self.addresses().values() for n, ip in net.items()}
