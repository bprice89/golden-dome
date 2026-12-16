"""Attack console: launches allowlisted lab scenarios, one at a time. Localhost only; POST only from its own page.

Kept out of mission control on purpose: that app stays read-only."""
import json
import os
import signal
import subprocess
import threading
import time
from pathlib import Path

from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from gd.config import ROOT
from gd.mission.app import _Headers
from gd.scenarios import s1, s5, s6

PORT = 8901
STATIC = Path(__file__).parent / "static"
ORIGINS = {f"http://127.0.0.1:{PORT}", f"http://localhost:{PORT}"}
LOG_TAIL = 80
TAIL_BYTES = 64 * 1024
KILL_GRACE_S = 5


def _steps(spec: dict) -> list[dict]:
    return [{k: st.get(k, "") for k in ("name", "technique", "host", "explain")} for st in spec["steps"]]


def default_scenarios() -> dict:
    return {
        "S1": {"title": "Web exploit on DVWA -> credential theft -> pivot to SSH/Redis -> persistence",
               "script": ROOT / "scenarios" / "S1" / "run.sh", "runs": s1.RUNS_DIR,
               "steps": _steps(s1.load_expected())},
        "S5": {"title": "Breakout box: web RCE -> steal SA token -> read secrets -> privileged pod -> node root",
               "script": ROOT / "scenarios" / "S5" / "run.sh", "runs": s5.RUNS_DIR,
               "steps": _steps(s5.load_expected())},
        "S6": {"title": "Laptop box: phish -> persistence -> steal SSH key -> beacon -> pivot to internal SSH",
               "script": ROOT / "scenarios" / "S6" / "run.sh", "runs": s6.RUNS_DIR,
               "steps": _steps(s6.load_expected())},
    }


class Runner:
    """At most one scenario process. Its log goes to a file; status reads the tail."""

    def __init__(self, log_dir: Path):
        self.log_dir = log_dir
        self.lock = threading.Lock()
        self.proc: subprocess.Popen | None = None
        self.scenario = self.started = self.log = self.run_dir = None
        self.stopped = False
        self.reaping = False  # a stopped chain's children may outlive bash until the delayed SIGKILL

    def running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def _stamp(self, name: str, runs: Path) -> str:
        """Run stamp unique against existing logs and run dirs (a quick relaunch must not reuse one)."""
        base = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        stamp, n = base, 1
        while (self.log_dir / f"{name}-{stamp}.log").exists() or (runs / stamp).exists():
            stamp, n = f"{base}-{n}", n + 1
        return stamp

    def start(self, name: str, sc: dict, hold_after: str | None = None) -> bool:
        with self.lock:
            if self.running() or self.reaping:
                return False
            self.log_dir.mkdir(parents=True, exist_ok=True)
            stamp = self._stamp(name, sc["runs"])
            log = self.log_dir / f"{name}-{stamp}.log"
            # The script records into exactly this dir, so status never shows another run's steps.
            env = {**os.environ, "GD_RUN_DIR": str(sc["runs"] / stamp)}
            env.pop("S1_HOLD_AFTER", None)
            if hold_after:  # the script waits after this step until /api/continue removes <run dir>/hold
                env["S1_HOLD_AFTER"] = hold_after
            with open(log, "xb") as out:
                # Own process group, so Stop ends the whole chain (bash, limactl, docker exec).
                self.proc = subprocess.Popen(["bash", str(sc["script"])], cwd=ROOT, stdout=out, env=env,
                                             stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                             start_new_session=True)
            self.scenario, self.started, self.run_dir, self.log, self.stopped = name, stamp, stamp, log, False
            return True

    def stop(self) -> bool:
        with self.lock:
            if not self.running():
                return False
            pgid = self.proc.pid
            try:
                os.killpg(pgid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                return False  # exited between the check and the kill (macOS: EPERM while leader is a zombie)
            self.stopped = self.reaping = True
        # Children (limactl, docker exec) may ignore TERM; make sure the group is gone.
        threading.Thread(target=self._reap, args=(pgid,), daemon=True).start()
        return True

    def _reap(self, pgid: int) -> None:
        time.sleep(KILL_GRACE_S)
        try:
            os.killpg(pgid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        with self.lock:
            self.reaping = False

    def snapshot(self) -> dict:
        with self.lock:
            return {"running": self.running(), "scenario": self.scenario, "started": self.started,
                    "exit_code": self.proc.poll() if self.proc else None, "stopped": self.stopped,
                    "run_dir": self.run_dir, "log_path": self.log}

    @staticmethod
    def tail(log: Path | None) -> str:
        """Last lines of the log, reading only its end."""
        if not log or not log.exists():
            return ""
        with open(log, "rb") as f:
            f.seek(max(0, log.stat().st_size - TAIL_BYTES))
            text = f.read().decode(errors="replace")
        return "\n".join(text.splitlines()[-LOG_TAIL:])


MAX_COMMAND = 2000


def _recorded(run_dir: Path, name: str, need: tuple[str, ...] = ("name",)) -> list[dict]:
    """JSON objects this launch has written so far (steps.jsonl, commands.jsonl), keeping only rows whose
    `need` fields are strings; long strings cut."""
    f = run_dir / name
    if not f.exists():
        return []
    out = []
    for line in f.read_text(errors="replace").splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue  # line being written
        if isinstance(row, dict) and all(isinstance(row.get(k), str) for k in need):
            out.append({k: (v[:MAX_COMMAND] + "…" if isinstance(v, str) and len(v) > MAX_COMMAND else v)
                        for k, v in row.items()})
    return out


def create_app(scenarios: dict | None = None, log_dir: Path | None = None) -> Starlette:
    scenarios = scenarios if scenarios is not None else default_scenarios()
    runner = Runner(log_dir or ROOT / "runs" / "attack-console")

    def guard(request: Request) -> JSONResponse | None:
        # A custom header makes any cross-site fetch need a CORS preflight, which this app never answers;
        # the Origin check refuses forms and anything else from another page.
        if request.headers.get("x-gd-attack") != "1" or request.headers.get("origin") not in ORIGINS:
            return JSONResponse({"error": "Forbidden", "detail": "launch only from the attack console page"}, 403)
        return None

    def list_scenarios(request):
        return JSONResponse([{"id": k, "title": v["title"], "steps": v["steps"]} for k, v in scenarios.items()])

    def status(request):
        snap = runner.snapshot()
        sc = scenarios.get(snap["scenario"] or "")
        log = snap.pop("log_path")
        run_dir = sc["runs"] / snap["run_dir"] if sc and snap["run_dir"] else None
        steps = _recorded(run_dir, "steps.jsonl") if run_dir else []
        commands = _recorded(run_dir, "commands.jsonl", need=("name", "target", "command")) if run_dir else []
        held = bool(run_dir and snap["running"] and (run_dir / "hold").exists())
        return JSONResponse({**snap, "log": runner.tail(log), "steps": steps, "commands": commands, "held": held})

    async def run(request):
        if (denied := guard(request)) is not None:
            return denied
        name = request.path_params["name"]
        if name not in scenarios:
            return JSONResponse({"error": "NotFound", "detail": f"no scenario {name!r}"}, 404)
        try:
            body = await request.json() if await request.body() else {}
        except ValueError:
            body = None
        if not isinstance(body, dict):
            return JSONResponse({"error": "Bad request", "detail": "body must be a JSON object"}, 400)
        hold = body.get("hold_after")
        if "hold_after" in body and hold not in {st["name"] for st in scenarios[name]["steps"]}:
            return JSONResponse({"error": "Bad request", "detail": f"hold_after must be a step of {name}"}, 400)
        if not runner.start(name, scenarios[name], hold):
            return JSONResponse({"error": "Busy", "detail": f"{runner.scenario} is still running or stopping"}, 409)
        return JSONResponse({"scenario": name, "started": runner.started}, 202)

    def resume(request):
        if (denied := guard(request)) is not None:
            return denied
        snap = runner.snapshot()
        sc = scenarios.get(snap["scenario"] or "")
        hold = sc["runs"] / snap["run_dir"] / "hold" if sc and snap["run_dir"] and snap["running"] else None
        try:
            hold.unlink()
        except (AttributeError, FileNotFoundError):
            return JSONResponse({"error": "Conflict", "detail": "no run is holding"}, 409)
        return JSONResponse({"continued": True})

    def stop(request):
        if (denied := guard(request)) is not None:
            return denied
        if not runner.stop():
            return JSONResponse({"error": "NotRunning", "detail": "nothing to stop"}, 409)
        return JSONResponse({"stopped": True})

    routes = [Route("/api/scenarios", list_scenarios, methods=["GET"]),
              Route("/api/status", status, methods=["GET"]),
              Route("/api/run/{name}", run, methods=["POST"]),
              Route("/api/stop", stop, methods=["POST"]),
              Route("/api/continue", resume, methods=["POST"]),
              Mount("/", StaticFiles(directory=STATIC, html=True, check_dir=False))]
    return Starlette(routes=routes, middleware=[
        Middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"]), Middleware(_Headers)])
