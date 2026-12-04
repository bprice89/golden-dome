"""`gd cases` lists cases; `gd case <id>` shows one case's alerts and triage steps."""
import argparse
import sys

from gd.config import load_settings
from gd.store.db import connect

SEV = {1: "info", 2: "low", 3: "med", 4: "high", 5: "crit"}
# Case alerts the latest ok triage didn't see and that are newer than its oldest shown alert:
# its verdict doesn't cover them. (Older unseen ones were dropped by the prompt cap on purpose.)
FRESH = """(SELECT count(*) FROM case_alerts ca JOIN alerts a ON a.id = ca.alert_id,
             (SELECT input_alert_ids AS ids FROM agent_steps WHERE case_id = c.id AND agent = 'triage'
               AND status = 'ok' ORDER BY id DESC LIMIT 1) s
           WHERE ca.case_id = c.id AND NOT a.id = ANY(s.ids)
             AND a.time > (SELECT min(time) FROM alerts WHERE id = ANY(s.ids)))"""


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


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="gd")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("cases")
    sub.add_parser("case").add_argument("id", type=int)
    args = p.parse_args(argv)
    with connect(load_settings()) as conn:
        return _case(conn, args.id) if args.cmd == "case" else (_cases(conn) or 0)


if __name__ == "__main__":
    sys.exit(main())
