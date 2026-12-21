"""`gd score-live`: run a scenario's attack against the live lab and score the whole pipeline.

Per scenario: preflight, run.sh (or --from an existing run), wait for the agents, score, close the run's cases.
Nothing is ever approved here: containment is scored as an agent proposal that passed the policy gate.
"""
import json
import statistics
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

import httpx
import psycopg

from gd.cases import close_case
from gd.config import ROOT
from gd.scenarios import s1, s5, s6, s7

RUNS_DIR = ROOT / "runs" / "score-live"
BASELINE = ROOT / "scenarios" / "score-live-baseline.json"
WAIT_S = 600  # per scenario, for detections to index and the agents to finish
SETTLE_S = 180  # after the attack, how long to keep waiting for steps not yet detected


@dataclass
class Scen:
    runs_dir: Path
    expected: Callable[[], dict]
    subs: Callable[[Path], dict]
    script: str


SCENARIOS = {
    "S1": Scen(s1.RUNS_DIR, s1.load_expected, lambda r: {"dvwa_ip": s1.load_dvwa_ip(r) or ""}, "scenarios/S1/run.sh"),
    "S5": Scen(s5.RUNS_DIR, s5.load_expected, lambda r: {"node_ip": s5.load_node_ip(r) or ""}, "scenarios/S5/run.sh"),
    "S6": Scen(s6.RUNS_DIR, s6.load_expected, lambda r: {"laptop_ip": s6.load_laptop_ip(r) or ""},
               "scenarios/S6/run.sh"),
    "S7": Scen(s7.RUNS_DIR, s7.load_expected, s7.load_ips, "scenarios/S7/run.sh"),
}


def hosts(expected: dict) -> set[str]:
    return {s["host"] for s in expected["steps"]}


def preflight(conn: psycopg.Connection, expected: dict, orchestrator_up: bool) -> list[str]:
    """Reasons not to run; empty means go. Refuses, never fixes."""
    from gd.actions.store import contained
    from gd.mission.queries import node_cases
    out = [] if orchestrator_up else ["orchestrator not running (make gd-run)"]
    held = contained(conn)
    out += [f"{h} is {held[h]}: undo its action first" for h in sorted(hosts(expected) | set(expected.get("contain", [])))
            if h in held]
    open_ = node_cases(conn)
    out += [f"case {open_[h]['case_id']} is open on {h}: close it first (it would absorb this run's alerts)"
            for h in sorted(hosts(expected)) if h in open_]
    return out


def run_cases(conn: psycopg.Connection, doc_ids: list[str]) -> list[int]:
    """Cases holding the alerts a run's detected steps matched."""
    return [r["case_id"] for r in conn.execute(
        "SELECT DISTINCT ca.case_id FROM alerts a JOIN case_alerts ca ON ca.alert_id = a.id "
        "WHERE a.uid = ANY(%s) ORDER BY ca.case_id", (doc_ids,))]


def settled(conn: psycopg.Connection, case_ids: list[int]) -> bool:
    """Every case has an ok triage and no job left queued or running."""
    if not case_ids:
        return False
    r = conn.execute(
        "SELECT (SELECT count(DISTINCT case_id) FROM agent_steps WHERE case_id = ANY(%(c)s) AND agent = 'triage' "
        "AND status = 'ok') AS triaged, (SELECT count(*) FROM jobs WHERE case_id = ANY(%(c)s) "
        "AND status IN ('pending', 'running') AND kind <> 'memory_embed') AS busy", {"c": case_ids}).fetchone()
    return r["triaged"] == len(case_ids) and r["busy"] == 0


def proposals(conn: psycopg.Connection, case_ids: list[int], contain: list[str]) -> list[dict]:
    """Agent proposals on the run's cases that passed the policy gate and target an expected host, oldest first."""
    return list(conn.execute(
        "SELECT id, case_id, kind, target, status, created_at FROM actions WHERE case_id = ANY(%s) "
        "AND proposed_by = 'agent' AND status <> 'rejected_by_policy' AND target = ANY(%s) ORDER BY created_at, id",
        (case_ids, contain)))


def score(conn: psycopg.Connection, steps: list[dict], expected: dict, search, subs: dict) -> dict:
    from gd.mission.queries import first_ok_triage
    out = []
    for r in s1.score(steps, expected, search, subs=subs):
        t = first_ok_triage(conn, r.doc_id) if r.doc_id else None
        out.append({"name": r.name, "detected": r.detected, "doc_id": r.doc_id, "start": r.start,
                    "ttd_s": r.ttd_s, "ttt_s": (t - r.start).total_seconds() if t else None})
    cids = run_cases(conn, [s["doc_id"] for s in out if s["doc_id"]])
    verdicts = {r["id"]: r["triage_verdict"] for r in conn.execute(
        "SELECT id, triage_verdict FROM cases WHERE id = ANY(%s)", (cids,))}
    contain = expected.get("contain", [])
    props = proposals(conn, cids, contain) if contain else []
    t0 = min((s["start"] for s in out), default=None)

    def med(k):
        xs = [s[k] for s in out if s[k] is not None]
        return statistics.median(xs) if xs else None
    return {
        "steps": [{k: v for k, v in s.items() if k != "start"} for s in out],
        "detected": sum(s["detected"] for s in out), "total": len(out),
        "median_ttd_s": med("ttd_s"), "median_ttt_s": med("ttt_s"),
        "cases": {str(k): v for k, v in verdicts.items()},
        "verdict_ok": bool(verdicts) and all(v in ("suspicious", "malicious") for v in verdicts.values()),
        # None: the scenario names no containable host (S5's box isn't a lab container).
        "contained": (bool(props) if contain else None),
        "proposal": ({"kind": props[0]["kind"], "target": props[0]["target"],
                      "after_s": (props[0]["created_at"] - t0).total_seconds()} if props else None),
    }


def regressions(got: dict, base: dict | None) -> list[str]:
    """What got worse than the baseline. Times are reported, never gated (one live run is too noisy)."""
    if not base:
        return []
    out = []
    if got["detected"] < base["detected"]:
        out.append(f"steps detected {got['detected']} < baseline {base['detected']}")
    if base["verdict_ok"] and not got["verdict_ok"]:
        out.append(f"a case was not called suspicious/malicious: {got['cases']}")
    if base.get("contained") and not got.get("contained"):
        out.append("containment was proposed in the baseline, not now")
    return out


def _new_run(runs_dir: Path, before: set[Path]) -> Path | None:
    new = [r for r in s1.runs(runs_dir) if r not in before]
    return new[-1] if new else None


def run_one(conn, name: str, search, *, from_run: Path | None = None, keep_open: bool = False,
            orchestrator_up: bool = True, attack=None, clock=time.monotonic, sleep=time.sleep,
            log=print) -> dict:
    sc = SCENARIOS[name]
    expected = sc.expected()
    if from_run is None:
        if why := preflight(conn, expected, orchestrator_up):
            return {"scenario": name, "error": "preflight: " + "; ".join(why)}
        # Only cases opened after this point are the run's own to close; grouping can add alerts to older ones.
        first_new = conn.execute("SELECT coalesce(max(id), 0) + 1 AS n FROM cases").fetchone()["n"]
        conn.commit()
        before = set(s1.runs(sc.runs_dir))
        log(f"{name}: running {sc.script} (live lab traffic)")
        rc = (attack or (lambda s: subprocess.run(["bash", s], cwd=ROOT).returncode))(sc.script)
        run = _new_run(sc.runs_dir, before)
        if rc != 0 or run is None:
            return {"scenario": name, "error": f"{sc.script} exited {rc}", "run": run.name if run else None}
    else:
        run, first_new = from_run, None
    try:
        steps = s1.load_steps(run)
    except (OSError, ValueError) as e:
        return {"scenario": name, "run": run.name, "error": f"can't read steps: {e}"}
    subs = sc.subs(run)
    if not all(subs.values()):
        return {"scenario": name, "run": run.name, "error": f"run has no {', '.join(k for k, v in subs.items() if not v)}"}
    t0 = clock()
    while True:  # --from scores once; a live run waits for indexing and the agents
        waited = clock() - t0
        try:
            got = score(conn, steps, expected, search, subs)
        except ValueError as e:
            return {"scenario": name, "run": run.name, "error": str(e)}
        except httpx.HTTPError as e:  # a transient indexer error: try again next pass
            conn.rollback()
            if from_run is not None or waited >= WAIT_S:
                return {"scenario": name, "run": run.name, "error": f"indexer: {type(e).__name__}"}
            log(f"{name}: indexer {type(e).__name__}, retrying")
            sleep(15)
            continue
        conn.commit()  # end the read transaction so the next pass sees the agents' writes
        cids = [int(c) for c in got["cases"]]
        if from_run is None and not cids and waited >= SETTLE_S:
            return {"scenario": name, "run": run.name,
                    "error": f"nothing detected after {waited:.0f}s: is the target up (S5 box, S6 laptop)?"}
        all_seen = got["detected"] == got["total"] or waited >= SETTLE_S
        if from_run is not None or (all_seen and settled(conn, cids)) or waited >= WAIT_S:
            got["timed_out"] = from_run is None and waited >= WAIT_S
            break
        log(f"{name}: {got['detected']}/{got['total']} detected, {len(cids)} case(s), waiting ({waited:.0f}s)")
        sleep(15)
    got["triaged_all"] = bool(cids) and conn.execute(
        "SELECT count(DISTINCT case_id) AS n FROM agent_steps WHERE case_id = ANY(%s) AND agent = 'triage' "
        "AND status = 'ok'", (cids,)).fetchone()["n"] == len(cids)
    if from_run is None:
        got["older_cases"] = [c for c in cids if c < first_new]  # opened before the run: never closed here
        # Cases the run opened that its step alerts don't reach (e.g. Falco on gd-kali seeing nmap). Left open,
        # their proposals would block the same action in the next scenario.
        got["side_cases"] = [r["id"] for r in conn.execute(
            "SELECT id FROM cases WHERE id >= %s AND status = 'open' AND NOT id = ANY(%s) ORDER BY id",
            (first_new, cids))]
        conn.commit()
        if not keep_open:
            for cid in [c for c in cids if c >= first_new] + got["side_cases"]:
                close_case(conn, cid, f"score-live run {run.name} scored", actor="score-live")
            conn.commit()
    return {"scenario": name, "run": run.name, **got}


def baseline_ok(r: dict) -> bool:
    """A timed-out run still counts once every case was triaged: detections and verdicts are final by then."""
    return "error" not in r and (not r.get("timed_out") or bool(r.get("triaged_all")))


def _fmt(s: float | None) -> str:
    return f"{s:.0f}s" if s is not None else "-"


def main(args, settings) -> int:
    from gd.connectors.wazuh import WazuhConnector
    from gd.demo import check_orchestrator, run_shell
    from gd.store.db import connect
    names = [n.strip().upper() for n in args.scen.split(",")]
    if bad := [n for n in names if n not in SCENARIOS]:
        print(f"unknown scenario(s): {', '.join(bad)} (have {', '.join(SCENARIOS)})", file=sys.stderr)
        return 2
    if args.from_run and len(names) != 1:
        print("--from scores one run: give one --scen", file=sys.stderr)
        return 2
    wazuh = WazuhConnector(settings.indexer_url, settings.indexer_user, settings.indexer_password)
    up = check_orchestrator(run_shell).status == "ok"
    base = json.loads(BASELINE.read_text()) if BASELINE.exists() else {}
    results = []
    with connect(settings) as conn:
        for n in names:
            try:
                results.append(run_one(conn, n, wazuh.search, keep_open=args.keep_open, orchestrator_up=up,
                                       from_run=Path(args.from_run) if args.from_run else None))
            except Exception as e:  # keep the other scenarios' results
                conn.rollback()
                results.append({"scenario": n, "error": f"{type(e).__name__}: {e}"})
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = RUNS_DIR / ts
    out.mkdir(parents=True, exist_ok=True)
    (out / "score.json").write_text(json.dumps(results, indent=2, default=str) + "\n")
    print(f"\n{'scen':5} {'run':18} {'steps':6} {'ttd':6} {'ttt':6} {'verdict':8} {'contain':8} proposal")
    bad = 0
    for r in results:
        if "error" in r:
            print(f"{r['scenario']:5} ERROR {r['error']}")
            bad += 1
            continue
        p = r["proposal"]
        c = "n/a" if r["contained"] is None else ("yes" if r["contained"] else "no")
        print(f"{r['scenario']:5} {r['run']:18} {r['detected']}/{r['total']:<4} {_fmt(r['median_ttd_s']):6} "
              f"{_fmt(r['median_ttt_s']):6} {'ok' if r['verdict_ok'] else 'BAD':8} {c:8} "
              + (f"{p['kind']} {p['target']} at {_fmt(p['after_s'])}" if p else "-")
              + ("  (timed out waiting)" if r.get("timed_out") else ""))
        if r.get("older_cases"):
            print(f"  note: case(s) {r['older_cases']} predate the run; left open")
        if r.get("side_cases"):
            print(f"  note: case(s) {r['side_cases']} opened during the run outside its steps; closed")
        for why in regressions(r, base.get(r["scenario"])):
            print(f"  REGRESSION: {why}")
            bad += 1
    print(f"wrote {out / 'score.json'}")
    if args.write_baseline:
        ok = [r for r in results if baseline_ok(r)]
        if len(ok) < len(results):
            print("baseline skips errored scenarios and timed-out ones with untriaged cases", file=sys.stderr)
        base.update({r["scenario"]: {k: r[k] for k in ("detected", "total", "verdict_ok", "contained")} for r in ok})
        BASELINE.write_text(json.dumps(base, indent=2, sort_keys=True) + "\n")
        print(f"wrote {BASELINE}")
    return 1 if bad else 0
