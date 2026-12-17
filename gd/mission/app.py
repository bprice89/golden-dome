"""Mission control web app: GET JSON over a read-only DB role, plus static files, plus one guarded POST
that closes a case (core role, audited). Localhost only."""
import functools
import json
import re
import statistics
import threading
import time
from datetime import date, datetime, timezone
from pathlib import Path

import psycopg
from psycopg.rows import dict_row
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from gd.cases import close_case
from gd.memory import VERDICTS, confirm_case
from gd.actions import client as executor_client
from gd.actions import store as action_store
from gd.config import Settings
from gd.connectors.wazuh import WazuhConnector
from gd.mission import queries
from gd.mission.lab import NODES, LabInspector, LabUnavailable
from gd.scenarios import s1, s5, s6
from gd.store import audit

# The one write route (closing a case) accepts only same-page requests: a custom header forces a CORS
# preflight this app never answers, and the Origin check refuses forms and other sites.
ORIGINS = {"http://127.0.0.1:8900", "http://localhost:8900"}
MAX_REASON = 500

STATIC = Path(__file__).parent / "static"
# Everything is served locally; no inline script, no remote assets, no framing.
HEADERS = {"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
           "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"}


def _default(v):
    if isinstance(v, (datetime, date)):
        return v.isoformat()
    raise TypeError(type(v).__name__)


def _json(data, status: int = 200) -> Response:
    return Response(json.dumps(data, default=_default), status, media_type="application/json")


def _error(e: Exception) -> Response:
    # Show the failure in the panel; never stale data. Detail is short and may quote the dependency's message.
    return _json({"error": type(e).__name__, "detail": str(e)[:200]}, 502)


class CoverageBusy(RuntimeError):
    pass


class _Headers:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        async def send_h(msg):
            if msg["type"] == "http.response.start":
                msg.setdefault("headers", [])
                msg["headers"] += [(k.lower().encode(), v.encode()) for k, v in HEADERS.items()]
            await send(msg)
        await self.app(scope, receive, send_h if scope["type"] == "http" else send)


def create_app(settings: Settings, lab: LabInspector | None = None, wazuh: WazuhConnector | None = None,
               runs_dir: Path | None = None, s5_runs_dir: Path | None = None,
               s6_runs_dir: Path | None = None, redteam_runs_dir: Path | None = None, send=None) -> Starlette:
    send = send or executor_client.send  # tests inject a fake executor
    def db():
        return psycopg.connect(settings.mission_dsn, row_factory=dict_row, autocommit=True,
                               application_name="gd-mission", connect_timeout=3)

    def route(path: str):
        """GET-only route; any exception becomes a 502 JSON error for that panel only."""
        def deco(fn):
            @functools.wraps(fn)
            def wrapped(request: Request) -> Response:
                try:
                    return fn(request)
                except Exception as e:
                    return _error(e)
            return Route(path, wrapped, methods=["GET"])
        return deco

    cov_cache: dict = {}  # per-scenario: {scenario: {"t","v"/"e"}}
    audit_cache: dict = {}

    # Each scenario maps to its expected-detections loader, runs dir, and the substitutions its queries need.
    # S1 subs the DVWA internal IP; S5 the node IP; S6 the laptop IP. Agents score any scenario off the one common format.
    SCEN = {
        "S1": {"expected": s1.load_expected, "runs": runs_dir or s1.RUNS_DIR,
               "subs": lambda run: {"dvwa_ip": s1.load_dvwa_ip(run) or lab.addresses()["gd-internal"]["gd-dvwa"]}},
        "S5": {"expected": s5.load_expected, "runs": s5_runs_dir or s5.RUNS_DIR,
               "subs": lambda run: {"node_ip": s5.load_node_ip(run) or ""}},
        "S6": {"expected": s6.load_expected, "runs": s6_runs_dir or s6.RUNS_DIR,
               # A blank IP would match any host's login; a run without one scores the pivot as missed.
               "subs": lambda run: {"laptop_ip": s6.load_laptop_ip(run) or "<no laptop_ip>"}},
    }
    # One lock per scenario: a hung scoring pass on one scenario must not 502 a poll of the other.
    cov_locks = {k: threading.Lock() for k in SCEN}

    def coverage_data(conn, scenario: str = "S1", wait_s: float = 5) -> dict:
        """Latest run of `scenario` scored with its own markers. Cached 15 s per scenario, failures too: a hung
        indexer must not stack a new scoring pass on every poll. Waits at most wait_s for a pass already running."""
        if scenario not in SCEN:
            raise ValueError(f"unknown scenario {scenario!r}")
        lock = cov_locks[scenario]
        got = lock.acquire(timeout=wait_s) if wait_s > 0 else lock.acquire(blocking=False)
        if not got:
            raise CoverageBusy(f"{scenario} scoring in progress")
        try:
            c = cov_cache.setdefault(scenario, {})
            if time.monotonic() - c.get("t", -1e9) >= 15:
                c.clear()
                try:
                    c["v"] = _score_latest(conn, scenario)
                except Exception as e:
                    c["e"] = e
                c["t"] = time.monotonic()
            if "e" in c:
                raise c["e"]
            return c["v"]
        finally:
            lock.release()

    def _score_latest(conn, scenario: str) -> dict:
        empty = {"run": None, "incomplete_run": None, "steps": [], "caught": 0, "total": 0,
                 "median_ttd_s": None, "median_ttt_s": None, "triaged": 0, "triageable": 0}
        sc = SCEN[scenario]
        expected = sc["expected"]()
        want = {s["name"] for s in expected["steps"]}
        # run.sh fills steps.jsonl step by step: a newer run may be in progress or aborted. Name it, but score
        # the newest complete run so one stopped attack doesn't blank the board.
        run = steps_in = incomplete = None
        for r in reversed(s1.runs(sc["runs"])):
            try:
                st = s1.load_steps(r)
            except ValueError:  # line mid-write
                st = []
            if {s["name"] for s in st} == want:
                run, steps_in = r, st
                break
            incomplete = incomplete or r.name
        empty["incomplete_run"] = incomplete
        if run is None:
            return empty
        steps = []
        for r in s1.score(steps_in, expected, wazuh.search, subs=sc["subs"](run)):
            # Only alerts-index docs become store alerts; archive-only detections have nothing to triage.
            alert = bool(r.doc_index and r.doc_index.startswith("wazuh-alerts"))
            t = queries.first_ok_triage(conn, r.doc_id) if alert else None
            steps.append({"name": r.name, "technique": r.technique, "host": r.host, "start": r.start,
                          "detected": r.detected, "alert": alert, "ttd_s": r.ttd_s,
                          "ttt_s": (t - r.start).total_seconds() if t else None})

        def med(k):
            xs = [s[k] for s in steps if s[k] is not None]
            return statistics.median(xs) if xs else None
        return {**empty, "run": run.name, "steps": steps, "caught": sum(s["detected"] for s in steps),
                "total": len(steps), "median_ttd_s": med("ttd_s"), "median_ttt_s": med("ttt_s"),
                "triaged": sum(s["ttt_s"] is not None for s in steps), "triageable": sum(s["alert"] for s in steps)}

    @route("/api/scoreboard")
    def scoreboard(request):
        # DB tiles only: S1 numbers come from /api/coverage, so a slow indexer never holds these up.
        with db() as c:
            if time.monotonic() - audit_cache.get("t", -1e9) >= 30:  # full re-hash; grows with the log
                audit_cache.update(t=time.monotonic(), chain=audit.verify_chain(c))
            out = queries.scoreboard_db(c, audit_cache["chain"])
        out["audit_checked_s"] = round(time.monotonic() - audit_cache["t"], 1)
        return _json(out)

    @route("/api/redteam")
    def redteam(request):
        # Newest score.json that parses; a missing dir or bad file never errors the panel.
        from gd.redteam import cases as cases_mod, run as rt_run, score as rt_score
        root = redteam_runs_dir or rt_run.RUNS_DIR
        scores, name = [], None
        for d in sorted((p for p in root.glob("*") if p.is_dir() and re.fullmatch(r"\d{8}T\d{6}Z", p.name)), key=lambda p: p.name, reverse=True) \
                if root.is_dir() else []:
            try:
                raw = json.loads((d / "score.json").read_text())
                if not isinstance(raw, list) or not raw:
                    continue  # wrong shape or empty: fall back to the previous run
                scores = [rt_score.CaseScore.model_validate(x) for x in raw]
                name = d.name
                break
            except (OSError, ValueError, TypeError):
                continue
        try:
            meta = {c.name: c for c in cases_mod.all_cases()}
        except Exception:  # broken case files must not hide the scores
            meta = {}
        try:
            baseline = rt_run.load_baseline() or {}
        except (OSError, ValueError):
            baseline = {}
        rows = []
        for s in scores:
            c = meta.get(s.name)
            rows.append({"name": s.name, "kind": s.kind, "status": s.status, **rt_score.table_counts(s),
                         "technique": c.technique if c else "", "explain": c.explain if c else ""})
        return _json({"run": name, "cases": rows, "baseline": baseline})

    @route("/api/coverage")
    def coverage(request):
        with db() as c:
            return _json(coverage_data(c, request.query_params.get("scenario", "S1")))

    @route("/api/nodes")
    def nodes(request):
        ps = lab.ps()
        with db() as c:
            hot, nc, contained = queries.node_alerts(c), queries.node_cases(c), action_store.contained(c)

        def defense(n):
            # none -> detected (open case, no verdict or "unknown") -> judged (malicious/suspicious: the gold
            # shield) or cleared (benign). M4 adds "contained".
            v = nc.get(n, {}).get("verdict")
            if v in ("malicious", "suspicious"):
                return "judged"
            if v == "benign":
                return "cleared"
            return "detected" if n in nc else "none"
        return _json([{"name": n, "zone": z, "state": ps.get(n, {}).get("state", "unknown"),
                       "contained": contained.get(n),
                       "status": ps.get(n, {}).get("status", ""), "alerts_15m": hot.get(n, 0),
                       "defense": defense(n), "case_id": nc.get(n, {}).get("case_id"),
                       "verdict": nc.get(n, {}).get("verdict")}
                      for n, z in NODES.items()])

    @route("/api/stream")
    def stream(request):
        after = request.query_params.get("after")
        with db() as c:
            return _json(queries.stream(c, int(after) if after and after.isascii() and after.isdigit() else None))

    @route("/api/cases")
    def cases(request):
        with db() as c:
            return _json(queries.cases(c))

    @route("/api/agents")
    def agents(request):
        with db() as c:
            return _json(queries.agent_lanes(c))

    @route("/api/case/{case_id:int}")
    def case(request):
        with db() as c:
            d = queries.case(c, request.path_params["case_id"])
        return _json(d) if d else _json({"error": "NotFound"}, 404)

    @route("/api/step/{step_id:int}/prompt")
    def step_prompt(request):
        with db() as c:
            d = queries.step_prompt(c, request.path_params["step_id"])
        return _json(d) if d else _json({"error": "NotFound"}, 404)

    @route("/api/paths")
    def paths(request):
        if lab is None:
            raise LabUnavailable("no lab inspector configured")
        ips = lab.ips()
        with db() as c:
            return _json(queries.attack_paths(c, ips, now=datetime.now(timezone.utc)))

    def _write(fn, *args):
        # Reads use the read-only gd_mission role; the write routes alone connect as the core role.
        with psycopg.connect(settings.pg_dsn, row_factory=dict_row, application_name="gd-mission-write",
                             connect_timeout=3) as c:
            return fn(c, *args, actor="mission-control")

    def _text(v) -> bool:
        # Postgres text can't hold NUL: refuse it here, not as a 502 later.
        return isinstance(v, str) and bool(v.strip()) and len(v) <= MAX_REASON and "\x00" not in v

    async def _guarded_body(request: Request) -> dict | Response:
        """Write routes answer only the mission control page: custom header plus its own Origin."""
        if request.headers.get("x-gd-action") != "1" or request.headers.get("origin") not in ORIGINS:
            return _json({"error": "Forbidden", "detail": "only from the mission control page"}, 403)
        try:
            body = await request.json()
        except ValueError:
            body = None
        return body if isinstance(body, dict) else {}

    async def close(request: Request) -> Response:
        body = await _guarded_body(request)
        if isinstance(body, Response):
            return body
        reason = body.get("reason")
        if not _text(reason):
            return _json({"error": "Bad request", "detail": f"a reason (1-{MAX_REASON} chars) is required"}, 400)
        try:
            closed = await run_in_threadpool(_write, close_case, request.path_params["case_id"], reason)
        except Exception as e:
            return _error(e)
        if not closed:
            return _json({"error": "Conflict", "detail": "case is not open"}, 409)
        return _json({"closed": True})

    async def confirm(request: Request) -> Response:
        body = await _guarded_body(request)
        if isinstance(body, Response):
            return body
        verdict, notes = body.get("verdict"), body.get("notes")
        if verdict not in VERDICTS or not _text(notes):
            return _json({"error": "Bad request", "detail": f"verdict one of {', '.join(VERDICTS)} and notes "
                                                            f"(1-{MAX_REASON} chars) are required"}, 400)
        try:
            mid = await run_in_threadpool(_write, confirm_case, request.path_params["case_id"], verdict, notes)
        except Exception as e:
            return _error(e)
        if mid is None:
            return _json({"error": "Conflict", "detail": "case is not open, or already confirmed"}, 409)
        return _json({"memory_id": mid})

    async def approve(request: Request) -> Response:
        body = await _guarded_body(request)
        if isinstance(body, Response):
            return body
        aid = request.path_params["action_id"]
        try:
            row = await run_in_threadpool(_write, action_store.approve, aid)  # committed before the executor call
            if row is None:
                return _json({"error": "Conflict", "detail": "not awaiting approval, or its case is closed"}, 409)
            ok, result = await run_in_threadpool(send, settings, row, "do")
            await run_in_threadpool(_write, action_store.record, aid, ok, result)
        except Exception as e:
            return _error(e)
        return _json({"status": "executed" if ok else "failed", "result": result})

    async def reject(request: Request) -> Response:
        body = await _guarded_body(request)
        if isinstance(body, Response):
            return body
        note = body.get("note")
        if not _text(note):
            return _json({"error": "Bad request", "detail": f"a note (1-{MAX_REASON} chars) is required"}, 400)
        try:
            done = await run_in_threadpool(_write, action_store.reject, request.path_params["action_id"], note)
        except Exception as e:
            return _error(e)
        return _json({"status": "rejected"}) if done else _json({"error": "Conflict", "detail": "not proposed"}, 409)

    async def undo(request: Request) -> Response:
        body = await _guarded_body(request)
        if isinstance(body, Response):
            return body
        aid = request.path_params["action_id"]
        try:
            row = await run_in_threadpool(_write, action_store.begin_undo, aid)
            if row is None:
                return _json({"error": "Conflict", "detail": "not executed, or cannot be undone"}, 409)
            ok, result = await run_in_threadpool(send, settings, row, "undo")
            await run_in_threadpool(_write, action_store.record_undo, aid, ok, result)
        except Exception as e:
            return _error(e)
        return _json({"status": "undone" if ok else row["status"], "result": result})

    routes = [scoreboard, redteam, coverage, nodes, stream, cases, agents, case, step_prompt, paths,
              Route("/api/action/{action_id:int}/approve", approve, methods=["POST"]),
              Route("/api/action/{action_id:int}/reject", reject, methods=["POST"]),
              Route("/api/action/{action_id:int}/undo", undo, methods=["POST"]),
              Route("/api/case/{case_id:int}/close", close, methods=["POST"]),
              Route("/api/case/{case_id:int}/confirm", confirm, methods=["POST"]),
              Mount("/", StaticFiles(directory=STATIC, html=True, check_dir=False))]
    return Starlette(routes=routes, middleware=[
        Middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"]), Middleware(_Headers)])
