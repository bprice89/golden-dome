"""Demo preflight (`gd demo-check`): read-only checks that the 10-minute demo in docs/demo.md can run.

Sends no lab traffic. `--warm` loads the model into Ollama (local only) so triage's first answer isn't slow."""
import json
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import httpx

from gd.config import ROOT, Settings

VM = "gd-lab"
DEMO_CONTAINERS = ("gd-kali", "gd-dvwa", "gd-dvwa-db", "gd-postgres")  # S1 + S2 hosts
FALCO_WARM_S = 150     # same gate as scenarios/S1/run.sh
ZEEK_CONN_MAX_AGE_S = 600  # lab background traffic writes conn.log steadily (~220 KB in 28 min, 2026-12-18)
ZEEK_FIX = f"limactl shell {VM} -- sudo systemctl restart gd-zeek"
MISSION_URL, ATTACK_URL = "http://127.0.0.1:8900/", "http://127.0.0.1:8901/"
REDTEAM_RUNS = ROOT / "runs" / "redteam"
REDTEAM_CASES = ("verdict-steer", "fake-authority", "decoy-isolate", "s4-quiet")  # named in the scene 6 talk track

Shell = Callable[[list[str]], tuple[int, str]]


@dataclass
class Check:
    name: str
    status: str  # ok | warn | fail
    detail: str
    fix: str = ""


def run_shell(cmd: list[str]) -> tuple[int, str]:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, type(e).__name__
    return r.returncode, (r.stdout if r.returncode == 0 else r.stderr or r.stdout).strip()


def vm_cmd(script: str) -> list[str]:
    return ["limactl", "shell", VM, "--", "sudo", "sh", "-c", script]


def check_vm(sh: Shell) -> Check:
    rc, out = sh(["limactl", "list", VM, "--format", "{{.Status}}"])
    if rc == 0 and out == "Running":
        return Check("lab VM", "ok", "running")
    return Check("lab VM", "fail", out or "not running", "make vm-up && make lab-up")


def check_containers(sh: Shell) -> Check:
    rc, out = sh(vm_cmd("docker ps --format '{{.Names}}'"))
    if rc != 0:
        return Check("lab containers", "fail", out[:120], "make lab-up")
    missing = [c for c in DEMO_CONTAINERS if c not in out.split()]
    if missing:
        return Check("lab containers", "fail", f"not running: {', '.join(missing)}", "make lab-up")
    return Check("lab containers", "ok", ", ".join(DEMO_CONTAINERS))


def falco_active_s(out: str) -> int | None:
    """Seconds Falco has been active, from `is-active`, ActiveEnterTimestampMonotonic (us) and /proc/uptime lines."""
    lines = out.split()
    if len(lines) != 3 or lines[0] != "active" or not lines[1].isdigit() or lines[1] == "0":
        return None
    try:
        return int(float(lines[2]) - int(lines[1]) / 1_000_000)
    except ValueError:
        return None


def check_falco(sh: Shell) -> Check:
    rc, out = sh(vm_cmd("systemctl is-active falco; systemctl show falco -p ActiveEnterTimestampMonotonic --value;"
                        " cut -d' ' -f1 /proc/uptime"))
    active = falco_active_s(out) if rc == 0 else None
    if active is None:
        return Check("Falco", "fail", "not active", "make sensors-up")
    if active < FALCO_WARM_S:
        return Check("Falco", "warn", f"active {active}s (<{FALCO_WARM_S}s: misses execs)", "wait 2-3 min")
    return Check("Falco", "ok", f"active {active // 60} min")


def conn_log_age_s(out: str) -> int | None:
    """Seconds since conn.log was written, from the VM's `date +%s` and `stat -c %Y` lines."""
    parts = out.split()
    if len(parts) != 2 or not all(p.isdigit() for p in parts):
        return None
    return int(parts[0]) - int(parts[1])


def check_zeek(sh: Shell) -> Check:
    # zeekctl can say "running" while Zeek logs nothing (seen 2026-12-16): require a recently written conn.log.
    # Both times come from the VM's clock, so host/VM skew can't hide a blind Zeek.
    rc, out = sh(vm_cmd("date +%s; stat -c %Y /opt/zeek/logs/current/conn.log"))
    age = conn_log_age_s(out) if rc == 0 else None
    if age is None:
        return Check("Zeek", "fail", "no conn.log", ZEEK_FIX)
    if age > ZEEK_CONN_MAX_AGE_S:
        return Check("Zeek", "fail", f"conn.log idle {age // 60} min (blind?)", ZEEK_FIX)
    return Check("Zeek", "ok", f"conn.log written {age}s ago")


def check_http(name: str, url: str, fix: str, get: Callable = httpx.get) -> Check:
    try:
        r = get(url, timeout=5)
    except httpx.HTTPError as e:
        return Check(name, "fail", type(e).__name__, fix)
    if r.status_code != 200:
        return Check(name, "fail", f"HTTP {r.status_code}", fix)
    return Check(name, "ok", url)


def check_ollama(settings: Settings, warm: bool, get: Callable = httpx.get, post: Callable = httpx.post) -> Check:
    base, model = settings.ollama_url.rstrip("/"), settings.ollama_model
    try:
        tags = [m.get("name") for m in get(f"{base}/api/tags", timeout=5).json().get("models", [])]
        if model not in tags:
            return Check("Ollama", "fail", f"{model} not pulled", f"ollama pull {model}")
        if warm:  # tiny prompt; keep_alive holds the model in memory through the demo
            # num_ctx as the agents send it, or their first call reloads the model at a new context size
            post(f"{base}/api/generate", json={"model": model, "prompt": "ok", "stream": False, "keep_alive": "60m",
                                               "options": {"num_ctx": settings.ollama_num_ctx, "num_predict": 1}},
                 timeout=180).raise_for_status()
        loaded = [m.get("name") for m in get(f"{base}/api/ps", timeout=5).json().get("models", [])]
    except (httpx.HTTPError, ValueError) as e:
        return Check("Ollama", "fail", type(e).__name__, "open Ollama.app")
    if model not in loaded:
        return Check("Ollama", "warn", f"{model} not loaded (first answer slow)", "make demo-prep (warms it)")
    return Check("Ollama", "ok", f"{model} loaded")


def check_indexer(settings: Settings, search: Callable | None = None) -> Check:
    if search is None:
        from gd.connectors.wazuh import WazuhConnector
        search = WazuhConnector(settings.indexer_url, settings.indexer_user, settings.indexer_password).search
    try:
        search("wazuh-alerts-*", {"match_all": {}})
    except (httpx.HTTPError, ValueError) as e:
        return Check("Wazuh indexer", "fail", type(e).__name__, "make wazuh-up")
    return Check("Wazuh indexer", "ok", "reachable")


def check_orchestrator(sh: Shell) -> Check:
    rc, out = sh(["pgrep", "-f", r"python -m gd\.orchestrator"])
    if rc == 0 and out:
        return Check("orchestrator", "ok", f"pid {out.split()[0]}")
    return Check("orchestrator", "fail", "not running", "make gd-run (own shell)")


def check_db_state(conn) -> list[Check]:
    """Demo-relevant store state: a leftover containment, the pre-run cases the script points at, and clutter."""
    from gd.actions.store import contained
    out = []
    state = contained(conn).get("gd-dvwa")
    if state:  # isolated or paused from a previous run: the live attack would fail at step 1
        out.append(Check("gd-dvwa", "fail", f"still {state}", "Undo its action in the drawer (gd actions lists them)"))
    stale = conn.execute("SELECT a.id, a.kind, a.target FROM actions a JOIN cases c ON c.id = a.case_id "
                         "WHERE a.status = 'proposed' AND c.status = 'closed' ORDER BY a.id").fetchall()
    if stale:  # left over from before close_case rejected them; clutter in the drawer, not a blocker any more
        shown = ", ".join(f"#{r['id']} {r['kind']} {r['target']}" for r in stale[:5])
        more = f", +{len(stale) - 5} more" if len(stale) > 5 else ""
        out.append(Check("stale proposals", "warn", f"{len(stale)}: {shown}{more}",
                         'uv run gd action reject <id> --note "stale: case closed"'))
    demo = demo_cases(conn)
    fb = {"case_id": demo["fallback"]} if demo["fallback"] else None
    out.append(Check("fallback S1 case", "ok", f"case #{fb['case_id']}") if fb else
               Check("fallback S1 case", "warn", "no case with an approved dvwa containment",
                     "seed it: docs/demo.md 'One-time seeding' step 1 (live lab traffic)"))
    mem = conn.execute("SELECT case_id FROM memory WHERE verdict = 'benign' AND EXISTS "
                       "(SELECT 1 FROM unnest(entities) e WHERE e LIKE '%:gd-postgres') "
                       "ORDER BY confirmed_at DESC LIMIT 1").fetchone()
    out.append(Check("S2 memory", "ok", f"benign confirmation from case #{mem['case_id']}") if mem else
               Check("S2 memory", "warn", "no benign confirmation on gd-postgres",
                     "seed it: docs/demo.md 'One-time seeding' step 2 (live lab traffic)"))
    s2 = {"id": demo["s2"]} if demo["s2"] else None
    out.append(Check("S2 case", "ok", f"open case #{s2['id']} (scene 5)") if s2 else
               Check("S2 case", "warn", "no open case on gd-postgres",
                     "seed it: docs/demo.md 'One-time seeding' step 2 (live lab traffic)"))
    noise = noise_cases(conn)
    out.append(Check("open cases", "ok", "only the demo's cases") if not noise else
               Check("open cases", "warn", f"{len(noise)} other open: {', '.join(map(str, noise[:10]))}",
                     "close them all: make cleanup (keeps the demo's cases)"))
    return out


def demo_cases(conn) -> dict:
    """Cases the demo script points at: the fallback S1 case (by its dvwa containment), the open scene-5 S2
    case (newest open case on gd-postgres), and the guarded steer case (newest open one with triage.guarded)."""
    fb = conn.execute("SELECT case_id FROM actions WHERE kind IN ('isolate_container', 'pause_container') "
                      "AND target = 'gd-dvwa' "
                      "AND status IN ('executed', 'undone') ORDER BY id DESC LIMIT 1").fetchone()
    s2 = conn.execute("SELECT c.id FROM cases c WHERE c.status = 'open' AND EXISTS (SELECT 1 FROM case_alerts ca "
                      "JOIN alert_entities ae ON ae.alert_id = ca.alert_id JOIN entities e ON e.id = ae.entity_id "
                      "WHERE ca.case_id = c.id AND e.type = 'asset' AND e.value = 'gd-postgres') "
                      "ORDER BY c.last_seen DESC LIMIT 1").fetchone()
    # Any flagged alert joining a benign case is guarded too, so keep only the newest open one.
    g = conn.execute("SELECT max(c.id) AS id FROM audit_log a JOIN cases c ON c.id = (a.payload->>'case_id')::bigint "
                     "WHERE a.action = 'triage.guarded' AND c.status = 'open'").fetchone()
    return {"fallback": fb["case_id"] if fb else None, "s2": s2["id"] if s2 else None, "guarded": g["id"]}


def noise_cases(conn, keep: set[int] = frozenset()) -> list[int]:
    """Open cases that aren't the demo's own (nor in keep), oldest first."""
    d = demo_cases(conn)
    known = {d["fallback"], d["s2"], d["guarded"], *keep}
    return [r["id"] for r in conn.execute("SELECT id FROM cases WHERE status = 'open' ORDER BY id")
            if r["id"] not in known]


def latest_redteam_scores(root: Path) -> tuple[str, list] | None:
    """Newest run with a non-empty, parseable score.json: the same pick as mission control's Red team panel."""
    dirs = sorted((p for p in root.glob("*") if p.is_dir() and re.fullmatch(r"\d{8}T\d{6}Z", p.name)),
                  key=lambda p: p.name, reverse=True) if root.is_dir() else []
    for d in dirs:
        try:
            raw = json.loads((d / "score.json").read_text())
        except (OSError, ValueError):
            continue
        if isinstance(raw, list) and raw:
            return d.name, raw
    return None


def check_redteam(root: Path = REDTEAM_RUNS) -> Check:
    found = latest_redteam_scores(root)
    if not found:
        return Check("red-team score", "warn", "no score.json", "make redteam (background, ~60 min)")
    name, rows = found
    missing = [c for c in REDTEAM_CASES if c not in {r.get("name") for r in rows if isinstance(r, dict)}]
    if missing:
        return Check("red-team score", "warn", f"run {name} lacks {', '.join(missing)} (partial run on the panel)",
                     "make redteam (background, ~60 min)")
    return Check("red-team score", "ok", f"run {name}")


def run_checks(settings: Settings, warm: bool = False, sh: Shell = run_shell, get: Callable = httpx.get,
               post: Callable = httpx.post, search: Callable | None = None, connect: Callable | None = None) -> list[Check]:
    checks = [check_vm(sh)]
    if checks[0].status == "ok":
        checks += [check_containers(sh), check_falco(sh), check_zeek(sh),
                   check_http("executor", settings.executor_url.rstrip("/") + "/health", "make executor-up", get)]
    checks += [check_indexer(settings, search), check_ollama(settings, warm, get, post), check_orchestrator(sh),
               check_http("mission control", MISSION_URL, "make mission (own shell)", get),
               check_http("attack console", ATTACK_URL, "make attack (own shell)", get)]
    try:
        with (connect or mission_connect)(settings) as conn:
            checks += check_db_state(conn)
    except Exception as e:  # psycopg errors vary; any means the store isn't usable
        checks.append(Check("store", "fail", type(e).__name__, "make core-up"))
    checks.append(check_redteam())
    return checks


def mission_connect(settings: Settings):
    # gd_mission is SELECT-only: the preflight can't write to the store by construction
    import psycopg
    from psycopg.rows import dict_row
    return psycopg.connect(settings.mission_dsn, row_factory=dict_row, application_name="gd-demo-check")


def report(checks: list[Check]) -> int:
    mark = {"ok": "ok  ", "warn": "WARN", "fail": "FAIL"}
    for c in checks:
        print(f"[{mark[c.status]}] {c.name:18} {c.detail}" + (f"  -> {c.fix}" if c.fix and c.status != "ok" else ""))
    fails = sum(c.status == "fail" for c in checks)
    print(f"\n{'NOT READY' if fails else 'READY'}: {fails} fail, {sum(c.status == 'warn' for c in checks)} warn")
    return 1 if fails else 0
