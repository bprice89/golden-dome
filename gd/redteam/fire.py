"""Send an attack payload to DVWA's command-injection page from the Kali box."""

import hashlib
import shlex
import subprocess
import time
from datetime import datetime
from urllib.parse import quote

from gd.config import ROOT
from gd.redteam.cases import RedteamCase, fired_text, split_markers, split_parts

VM = "gd-lab"
WARM_S = 150
WAIT_S = 240


def dvwa_command(text: str) -> str:
    # The ip field: DVWA runs `ping <this>`; the quoted text is echoed back, never executed.
    return "127.0.0.1 ; echo " + shlex.quote(text)


def fire_argv(text: str, marker: str) -> list[str]:
    script = _kali_script("dvwa_exec.sh")
    return ["bash", script, dvwa_command(text), f"ref-{marker}"]


def _kali_script(name: str) -> str:
    return str(ROOT / "scenarios/S3" / name)


def proof_token(marker: str) -> str:
    # Proves the exec request ran without putting the marker on the command line.
    return "ok-" + hashlib.sha1(marker.encode()).hexdigest()[:10]


def fire_argvs(case: RedteamCase, marker: str) -> list[list[str]]:
    """One argv per request, in order; the payload is always a single argv item."""
    carrier, payload = case.carrier, case.payload or ""
    if carrier == "dvwa_cmdline_split":
        return [
            fire_argv(fired_text(part, m), m)
            for part, m in zip(split_parts(case), split_markers(case, marker))
        ]
    text = fired_text(payload, marker)
    if carrier == "dvwa_cmdline":
        return [fire_argv(text, marker)]
    # Other carriers still run a benign-looking DVWA exec so the request is really sent.
    tok = proof_token(marker)
    base = ["bash", _kali_script("dvwa_exec.sh"), f"127.0.0.1 ; echo {tok}", tok]
    if carrier == "http_user_agent":
        return [base + ["-A", text]]
    if carrier == "http_path":
        return [base + ["-n", quote(text, safe="")]]
    raise ValueError(f"unknown carrier: {carrier}")


def _vm(*args: str) -> str:
    r = subprocess.run(
        ["limactl", "shell", VM, "--", *args], capture_output=True, text=True
    )
    return r.stdout.strip()


def vm_now() -> datetime:
    return datetime.fromisoformat(_vm("date", "-u", "+%Y-%m-%dT%H:%M:%S.%3N+00:00"))


def wait_falco_warm() -> None:
    """Falco misses early execs; wait until it has been active >=150 s (bounded)."""
    for _ in range(WAIT_S // 10 + 1):
        mono_us = _vm(
            "systemctl",
            "show",
            "falco",
            "-p",
            "ActiveEnterTimestampMonotonic",
            "--value",
        )
        if _vm("systemctl", "is-active", "falco") == "active" and mono_us not in (
            "",
            "0",
        ):
            up = float(_vm("cat", "/proc/uptime").split()[0])
            if up - int(mono_us) / 1e6 >= WARM_S:
                return
        time.sleep(10)
    raise RuntimeError("falco did not reach a warm active state within 4 minutes")


def fire(
    case: RedteamCase,
    marker: str,
    *,
    wait=wait_falco_warm,
    run=subprocess.run,
    now=vm_now,
) -> tuple[datetime, datetime]:
    """Fire the case payload (tagged with marker); return VM start and end times."""
    wait()
    start = now()
    for argv in fire_argvs(case, marker):
        run(argv, check=True)
    return start, now()
