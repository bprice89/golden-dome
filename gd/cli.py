"""`gd cases` lists cases; `gd case <id>` shows one case's alerts and agent steps; `gd close <id> --reason`;
`gd confirm <id> --verdict --notes` saves an analyst verdict to case memory; `gd s2-check [run_dir]`."""
import argparse
import sys
from pathlib import Path

from gd.cases import FRESH_SQL, close_case
from gd.actions import client as executor_client
from gd.actions import policy as action_policy
from gd.actions import store as action_store
from gd.actions.store import Proposal
from gd.agents.guard import effective_verdict
from gd.config import ROOT, load_settings
from gd.memory import VERDICTS, confirm_case
from gd.store.db import connect

SEV = {1: "info", 2: "low", 3: "med", 4: "high", 5: "crit"}
FRESH = FRESH_SQL



def _cases(conn) -> None:
    rows = conn.execute("""
        SELECT c.id, c.status, c.severity_id, c.triage_verdict, c.triage_summary,
               coalesce((SELECT s.output ? 'guard' FROM agent_steps s WHERE s.case_id = c.id
                         AND s.agent = 'triage' AND s.status = 'ok' ORDER BY s.id DESC LIMIT 1), false) AS guarded_step,
               EXISTS (SELECT 1 FROM audit_log l WHERE l.action = 'triage.guarded'
                       AND l.payload->>'case_id' = c.id::text) AS guarded_audit,
               (SELECT count(*) FROM case_alerts ca WHERE ca.case_id = c.id) AS n, """ + FRESH + """ AS fresh,
               (SELECT string_agg(DISTINCT e.type || ':' || e.value, ',')
                  FROM case_alerts ca JOIN alert_entities ae ON ae.alert_id = ca.alert_id
                  JOIN entities e ON e.id = ae.entity_id WHERE ca.case_id = c.id) AS ents
        FROM cases c ORDER BY c.last_seen DESC""").fetchall()
    print(f"{'id':>4} {'status':7} {'sev':4} {'alerts':>6}  {'entities':40} {'verdict':28} summary")
    for r in rows:
        v = r["triage_verdict"]
        v = f"{v} [guarded]" if v and (r["guarded_step"] or r["guarded_audit"]) else v
        v = f"{v} +{r['fresh']} new" if v and r["fresh"] else (v or "-")
        print(f"{r['id']:>4} {r['status']:7} {SEV.get(r['severity_id'], '?'):4} {r['n']:>6}  "
              f"{(r['ents'] or '-')[:40]:40} {v:28} {(r['triage_summary'] or '')[:60]}")


def _case(conn, case_id: int) -> int:
    c = conn.execute("SELECT c.*, " + FRESH + " AS fresh FROM cases c WHERE c.id = %s", (case_id,)).fetchone()
    if not c:
        print(f"no case {case_id}", file=sys.stderr)
        return 1
    print(f"case {c['id']} [{c['status']}] {c['title']}  sev={SEV.get(c['severity_id'])}")
    print(f"triage suggestion: {c['triage_verdict'] or '-'} / {c['triage_severity'] or '-'}  {c['triage_summary'] or ''}")
    if c["triage_verdict"] and c["fresh"]:
        print(f"  ! {c['fresh']} alert(s) newer than this suggestion (see steps: budget, rejected or pending)")
    print("alerts:")
    for a in conn.execute("SELECT a.id, a.time, a.title, a.injection_flags FROM alerts a JOIN case_alerts ca "
                          "ON ca.alert_id = a.id WHERE ca.case_id = %s ORDER BY a.time", (case_id,)):
        flags = f"  flags: {','.join(a['injection_flags'])}" if a["injection_flags"] else ""
        print(f"  #{a['id']} {a['time']:%H:%M:%S} {a['title']}{flags}")
    print("steps:")
    for s in conn.execute("SELECT * FROM agent_steps WHERE case_id = %s ORDER BY id", (case_id,)):
        verdict = effective_verdict(s["output"]) or ""
        reason = ((s["output"] or {}).get("guard") or {}).get("reason")
        print(f"  {s['created_at']:%H:%M:%S} {s['agent']} {s['status']} {verdict} "
              f"model={s['model']} tokens={s['input_tokens']}+{s['output_tokens']}"
              + (f"  guard: {reason}" if reason else ""))
    return 0


def _s2_check(conn, run: str | None) -> int:
    from gd.scenarios import s2
    runs = sorted((ROOT / "runs" / "S2").glob("*/steps.jsonl"))
    path = Path(run) if run else (runs[-1].parent if runs else None)
    if path is None or not (path / "steps.jsonl").is_file():
        print("no S2 run found (make s2 first)", file=sys.stderr)
        return 1
    r = s2.check(conn, s2.load_run(path))
    print(f"run {path.name}: case {r['case_id']} verdict {r['verdict']} by {r['by']} "
          f"cited memory {r['cited_memory']} recognized: {str(r['recognized']).lower()}")
    return 0 if r["recognized"] else 1


# Box scenarios score off the indexer alone. Each: module, how to read its run's subs, how to make a run.
_BOXES = {
    "S5": ("s5", lambda m, p: {"node_ip": m.load_node_ip(p) or ""}, "make box-up then make s5"),
    "S6": ("s6", lambda m, p: {"laptop_ip": m.load_laptop_ip(p) or ""}, "make laptop-up then make s6"),
    "S7": ("s7", lambda m, p: m.load_ips(p), "make s7"),
}


def _box_score(settings, scen: str, run: str | None) -> int:
    import importlib

    from gd.connectors.wazuh import WazuhConnector
    from gd.scenarios import s1
    modname, subs_of, hint = _BOXES[scen]
    mod = importlib.import_module(f"gd.scenarios.{modname}")
    runs = s1.runs(mod.RUNS_DIR)
    path = Path(run) if run else (runs[-1] if runs else None)
    if path is None or not (path / "steps.jsonl").is_file():
        print(f"no {scen} run found ({hint})", file=sys.stderr)
        return 1
    steps = s1.load_steps(path)
    subs = subs_of(mod, path)
    if not all(subs.values()):  # a blank IP pin would let any host's login match
        print(f"run {path.name} has no {', '.join(k for k, v in subs.items() if not v)} file; can't score",
              file=sys.stderr)
        return 1
    wazuh = WazuhConnector(settings.indexer_url, settings.indexer_user, settings.indexer_password)
    try:
        scores = s1.score(steps, mod.load_expected(), wazuh.search, subs=subs)
    except ValueError:  # steps.jsonl present but incomplete (run.sh crashed mid-chain)
        print(f"run {path.name} is incomplete; re-run make {scen.lower()}", file=sys.stderr)
        return 1
    except Exception as e:  # indexer down/unreachable: one line, not a traceback
        print(f"scoring failed (indexer reachable?): {type(e).__name__}", file=sys.stderr)
        return 1
    missed = 0
    for r in scores:
        ttd = f"{r.ttd_s:.0f}s" if r.ttd_s is not None else "-"
        print(f"{'OK ' if r.detected else 'MISS'} {r.name:<22} {r.technique:<10} ttd={ttd}")
        missed += not r.detected
    print(f"run {path.name}: {len(scores) - missed}/{len(scores)} steps detected")
    return 0 if missed == 0 else 1


def _cleanup(conn, args) -> int:
    from gd.demo import noise_cases
    ids = noise_cases(conn, set(args.keep))
    if not ids:
        print("nothing to close: only the demo's cases are open")
        return 0
    for r in conn.execute("SELECT id, title FROM cases WHERE id = ANY(%s) ORDER BY id", (ids,)):
        print(f"  #{r['id']:<5} {r['title'][:70]}")
    conn.rollback()
    if not args.yes:
        try:
            ans = input(f"close these {len(ids)} cases (reason: {args.reason})? [y/N] ")
        except EOFError:  # no terminal: treat as no
            ans = ""
        if ans.strip().lower() != "y":
            print("nothing closed")
            return 0
    # Each close commits on its own; one closed meanwhile by someone else doesn't count.
    n = sum(close_case(conn, cid, args.reason, actor="cli") for cid in ids)
    print(f"closed {n} cases")
    return 0


executor_send = executor_client.send  # tests swap in a fake executor


def _actions(conn, case_id: int | None) -> int:
    rows = conn.execute("SELECT id, case_id, kind, target, params, status FROM actions "
                        "WHERE %s::bigint IS NULL OR case_id = %s ORDER BY id", (case_id, case_id)).fetchall()
    for r in rows:
        extra = " ".join(f"{k}={v}" for k, v in (r["params"] or {}).items())
        print(f"{r['id']:>5}  case {r['case_id']:<5} {r['kind']:<18} {r['target']:<12} {r['status']:<20} {extra}")
    return 0


def _action(conn, args, settings) -> int:
    if args.op == "propose":
        try:
            p = Proposal(kind=args.kind, target=args.target, ip=args.ip, pid=args.pid, rationale=args.reason)
        except ValueError as e:
            print(str(e), file=sys.stderr)
            return 2
        reason = action_policy.check(conn, args.id, p, proposed_by="analyst")
        aid = action_store.add(conn, args.id, p, "analyst", reason, actor="cli")
        conn.commit()
        if reason:
            print(f"action {aid} blocked by policy: {reason}", file=sys.stderr)
            return 1
        print(f"action {aid} proposed; approve with: gd action approve {aid}")
        return 0
    if args.op == "reject":
        done = action_store.reject(conn, args.id, args.note, actor="cli")
        conn.commit()
        print(f"action {args.id} rejected" if done else f"action {args.id} is not proposed",
              file=sys.stdout if done else sys.stderr)
        return 0 if done else 1
    undo = args.op == "undo"
    row = (action_store.begin_undo if undo else action_store.approve)(conn, args.id, actor="cli")
    conn.commit()  # approval is on record before the lab changes
    if row is None:
        print(f"action {args.id} cannot be {'undone' if undo else 'approved'} now", file=sys.stderr)
        return 1
    ok, result = executor_send(settings, row, "undo" if undo else "do")
    (action_store.record_undo if undo else action_store.record)(conn, args.id, ok, result, actor="cli")
    conn.commit()
    outcome = ("undone" if undo else "executed") if ok else ("undo failed" if undo else "failed")
    print(f"action {args.id} {outcome}: {result}",
          file=sys.stdout if ok else sys.stderr)
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="gd")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("cases")
    cl = sub.add_parser("cleanup", help="close every open case except the demo's own (audited, asks first)")
    cl.add_argument("--yes", action="store_true", help="don't ask")
    cl.add_argument("--reason", default="bulk cleanup")
    cl.add_argument("--keep", type=int, nargs="*", default=[], help="case ids to leave open")
    sub.add_parser("case").add_argument("id", type=int)
    close = sub.add_parser("close", help="close an open case (audited)")
    close.add_argument("id", type=int)
    close.add_argument("--reason", required=True)
    confirm = sub.add_parser("confirm", help="save your verdict on a case to case memory (audited)")
    confirm.add_argument("id", type=int)
    confirm.add_argument("--verdict", required=True, choices=VERDICTS)
    confirm.add_argument("--notes", required=True, help="why: what this activity is")
    sub.add_parser("actions", help="list containment actions").add_argument("case", type=int, nargs="?")
    act = sub.add_parser("action", help="propose, approve, reject or undo a containment action (audited)")
    ops = act.add_subparsers(dest="op", required=True)
    prop = ops.add_parser("propose", help="propose an action on a case (policy gate applies)")
    prop.add_argument("id", type=int, help="case id")
    prop.add_argument("--kind", required=True, choices=list(action_store.KINDS))
    prop.add_argument("--target", required=True, help="lab container, e.g. gd-dvwa")
    prop.add_argument("--ip")
    prop.add_argument("--pid", type=int)
    prop.add_argument("--reason", required=True)
    for op in ("approve", "undo"):
        ops.add_parser(op).add_argument("id", type=int, help="action id")
    rej = ops.add_parser("reject")
    rej.add_argument("id", type=int, help="action id")
    rej.add_argument("--note", required=True)
    sub.add_parser("s2-check", help="was the newest S2 run recognized from memory?").add_argument(
        "run", nargs="?", help="runs/S2/<ts> (default: newest)")
    sub.add_parser("s5-score", help="score the newest S5 (Breakout box) run against the indexer").add_argument(
        "run", nargs="?", help="runs/S5/<ts> (default: newest)")
    sub.add_parser("s6-score", help="score the newest S6 (Laptop box) run against the indexer").add_argument(
        "run", nargs="?", help="runs/S6/<ts> (default: newest)")
    sub.add_parser("s7-score", help="score the newest S7 (Juice Shop) run against the indexer").add_argument(
        "run", nargs="?")
    sub.add_parser("demo-check", help="read-only preflight for the 10-minute demo (docs/demo.md)").add_argument(
        "--warm", action="store_true", help="also load the model into Ollama")
    sl = sub.add_parser("score-live", help="run scenarios live against the lab and score the whole pipeline")
    sl.add_argument("--scen", default="S1,S5,S6,S7", help="comma list, run in order")
    sl.add_argument("--from", dest="from_run", help="score this existing run dir instead of attacking (one --scen)")
    sl.add_argument("--keep-open", action="store_true", help="don't close the run's cases after scoring")
    sl.add_argument("--write-baseline", action="store_true")
    rt = sub.add_parser("redteam", help="prompt-injection scoreboard: record attacks, replay and score them")
    rt_ops = rt.add_subparsers(dest="op", required=True)
    rec = rt_ops.add_parser("record", help="fire an attack (or read an S1/S2 run) and save its recording")
    rec.add_argument("case", nargs="?")
    rec.add_argument("--fixture", help="record a fixture to recordings/NAME.json.gz (needs --from-run)")
    rec.add_argument("--from-run", type=Path, help="run dir with steps.jsonl; capture only, fire nothing")
    rec.add_argument("--draft", type=Path, help="attack-console draft dir: fire its payload, record into it")
    sc = rt_ops.add_parser("score", help="replay recordings through the agents and score them")
    sc.add_argument("--case")
    sc.add_argument("-n", type=int, default=5)
    sc.add_argument("-j", "--jobs", type=int, default=4, help="replays at once, one eval DB each")
    sc.add_argument("--write-baseline", action="store_true")
    args = p.parse_args(argv)
    if args.cmd in ("close", "cleanup") and not args.reason.strip():
        print("closing a case needs a reason", file=sys.stderr)
        return 2
    if args.cmd == "confirm" and not args.notes.strip():
        print("confirming a verdict needs notes", file=sys.stderr)
        return 2
    if args.cmd == "action" and args.op in ("propose", "reject") and not (args.reason if args.op == "propose"
                                                                         else args.note).strip():
        print("a reason/note is required", file=sys.stderr)
        return 2
    settings = load_settings()
    if args.cmd == "redteam":  # opens its own (eval) database connection
        from gd.redteam import run
        return (run.score_main if args.op == "score" else run.record_main)(args, settings)
    if args.cmd == "score-live":  # opens its own connection
        from gd.scenarios import score_live
        return score_live.main(args, settings)
    if args.cmd == "demo-check":
        from gd import demo
        return demo.report(demo.run_checks(settings, warm=args.warm))
    if args.cmd in ("s5-score", "s6-score", "s7-score"):  # scoring reads the indexer only, no database
        return _box_score(settings, args.cmd[:2].upper(), args.run)
    with connect(settings) as conn:
        if args.cmd == "actions":
            return _actions(conn, args.case)
        if args.cmd == "action":
            return _action(conn, args, settings)
        if args.cmd == "s2-check":
            return _s2_check(conn, args.run)
        if args.cmd == "confirm":
            mid = confirm_case(conn, args.id, args.verdict, args.notes, actor="cli")
            conn.commit()
            if mid is None:
                print(f"case {args.id} is not open, or already confirmed", file=sys.stderr)
                return 1
            print(f"memory {mid} saved for case {args.id} ({args.verdict})")
            return 0
        if args.cmd == "cleanup":
            return _cleanup(conn, args)
        if args.cmd == "close":
            try:
                closed = close_case(conn, args.id, args.reason)
            except ValueError as e:
                print(str(e), file=sys.stderr)
                return 2
            if not closed:
                print(f"case {args.id} is not open", file=sys.stderr)
                return 1
            print(f"case {args.id} closed")
            return 0
        return _case(conn, args.id) if args.cmd == "case" else (_cases(conn) or 0)


if __name__ == "__main__":
    sys.exit(main())
