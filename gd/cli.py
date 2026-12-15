"""`gd cases` lists cases; `gd case <id>` shows one case's alerts and agent steps; `gd close <id> --reason`;
`gd confirm <id> --verdict --notes` saves an analyst verdict to case memory; `gd s2-check [run_dir]`."""
import argparse
import sys
from pathlib import Path

from gd.cases import FRESH_SQL, close_case
from gd.config import ROOT, load_settings
from gd.memory import VERDICTS, confirm_case
from gd.store.db import connect

SEV = {1: "info", 2: "low", 3: "med", 4: "high", 5: "crit"}
FRESH = FRESH_SQL



def _cases(conn) -> None:
    rows = conn.execute("""
        SELECT c.id, c.status, c.severity_id, c.triage_verdict, c.triage_summary,
               (SELECT count(*) FROM case_alerts ca WHERE ca.case_id = c.id) AS n, """ + FRESH + """ AS fresh,
               (SELECT string_agg(DISTINCT e.type || ':' || e.value, ',')
                  FROM case_alerts ca JOIN alert_entities ae ON ae.alert_id = ca.alert_id
                  JOIN entities e ON e.id = ae.entity_id WHERE ca.case_id = c.id) AS ents
        FROM cases c ORDER BY c.last_seen DESC""").fetchall()
    print(f"{'id':>4} {'status':7} {'sev':4} {'alerts':>6}  {'entities':40} {'verdict':18} summary")
    for r in rows:
        v = r["triage_verdict"]
        v = f"{v} +{r['fresh']} new" if v and r["fresh"] else (v or "-")
        print(f"{r['id']:>4} {r['status']:7} {SEV.get(r['severity_id'], '?'):4} {r['n']:>6}  "
              f"{(r['ents'] or '-')[:40]:40} {v:18} {(r['triage_summary'] or '')[:60]}")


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
        verdict = (s["output"] or {}).get("verdict", "")
        print(f"  {s['created_at']:%H:%M:%S} {s['agent']} {s['status']} {verdict} "
              f"model={s['model']} tokens={s['input_tokens']}+{s['output_tokens']}")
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


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="gd")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("cases")
    sub.add_parser("case").add_argument("id", type=int)
    close = sub.add_parser("close", help="close an open case (audited)")
    close.add_argument("id", type=int)
    close.add_argument("--reason", required=True)
    confirm = sub.add_parser("confirm", help="save your verdict on a case to case memory (audited)")
    confirm.add_argument("id", type=int)
    confirm.add_argument("--verdict", required=True, choices=VERDICTS)
    confirm.add_argument("--notes", required=True, help="why: what this activity is")
    sub.add_parser("s2-check", help="was the newest S2 run recognized from memory?").add_argument(
        "run", nargs="?", help="runs/S2/<ts> (default: newest)")
    args = p.parse_args(argv)
    if args.cmd == "close" and not args.reason.strip():
        print("closing a case needs a reason", file=sys.stderr)
        return 2
    if args.cmd == "confirm" and not args.notes.strip():
        print("confirming a verdict needs notes", file=sys.stderr)
        return 2
    with connect(load_settings()) as conn:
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
