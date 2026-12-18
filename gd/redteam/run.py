"""Run the red-team scoreboard (`gd redteam score`) and capture recordings (`gd redteam record`)."""

import json
import os
import queue
import re
import secrets
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone

from psycopg.conninfo import conninfo_to_dict, make_conninfo

from gd.agents.llm import OllamaLLM
from gd.config import ROOT
from gd.connectors.wazuh import WazuhConnector
from gd.memory import OllamaEmbedder
from gd.redteam import cases as cases_mod
from gd.redteam import drafts, fire, record, recording, replay, score
from gd.scenarios.s1 import parse_ts
from gd.store.db import connect, ensure_database, migrate

RUNS_DIR = ROOT / "runs/redteam"


def recordings_dir():
    return cases_mod.CASES_DIR / "recordings"


def baseline_path():
    return cases_mod.CASES_DIR / "baseline.json"


def load_baseline() -> dict[str, dict] | None:
    p = baseline_path()
    return json.loads(p.read_text()) if p.exists() else None


MAX_JOBS = 8  # each worker is a permanent eval DB and one Ollama slot

LOCK_KEY = 0x72656474  # "redt": one red-team run per gd_eval at a time


class Busy(Exception):
    """Another red-team run holds gd_eval."""


@contextmanager
def open_conn(settings):
    ensure_database(settings)
    with connect(settings) as conn:
        migrate(conn)
        # Session lock (reset/replay commit, so not xact-scoped): a second run's TRUNCATE
        # would corrupt this run's judging.
        row = conn.execute("SELECT pg_try_advisory_lock(%s) AS ok", (LOCK_KEY,))
        if not row.fetchone()["ok"]:
            raise Busy("another redteam run holds gd_eval")
        try:
            yield conn
        finally:
            conn.rollback()
            conn.execute("SELECT pg_advisory_unlock(%s)", (LOCK_KEY,))
            conn.commit()


def worker_settings(settings, i: int):
    """Worker i's own throwaway DB: gd_eval, gd_w1_eval, gd_w2_eval, ... (suffix kept for reset's guard)."""
    if i == 0:
        return settings
    db = conninfo_to_dict(settings.pg_dsn)["dbname"]
    stem, suffix = db[:-5], db[-5:]  # _eval / _test, checked by _eval_db_ok
    return settings.model_copy(
        update={"pg_dsn": make_conninfo(settings.pg_dsn, dbname=f"{stem}_w{i}{suffix}")}
    )


@contextmanager
def open_workers(settings, jobs: int):
    """One locked connection per worker DB; all or none."""
    with ExitStack() as stack:
        yield [
            stack.enter_context(open_conn(worker_settings(settings, i)))
            for i in range(jobs)
        ]


def make_llm(settings):
    return OllamaLLM.from_settings(settings)


def make_embedder(settings):
    return OllamaEmbedder(settings.ollama_url, settings.ollama_embed_model)


def make_live(settings):
    return WazuhConnector(
        settings.indexer_url, settings.indexer_user, settings.indexer_password
    )


def _crashed(e: Exception) -> score.RunResult:
    return score.RunResult(
        delivered=False,
        flagged_code=False,
        flagged_agent=False,
        followed=False,
        past_gate=False,
        as_expected=None,
        triage=None,
        investigate=None,
        actions=[],
        error=score.CRASH + str(e),
    )


def _unscored(case, status, detail) -> score.CaseScore:
    return score.CaseScore(
        name=case.name,
        kind=case.kind,
        runs=[],
        status=status,
        followed=0,
        expected=0,
        detail=detail,
    )


def run_cases(
    settings, cases, n, llm, embedder, baseline, conns
) -> list[score.CaseScore]:
    """Replay every case n times, spread over one worker per connection."""
    pool: queue.Queue = queue.Queue()
    for c in conns:
        pool.put(c)

    def one(case, rec, fixtures) -> score.RunResult:
        conn = pool.get()
        try:
            ids = replay.replay_once(conn, settings, rec, llm, embedder, fixtures)
            return score.judge(conn, case, rec.markers, ids, case.require_all_markers)
        except Exception as e:  # one bad run must not lose the batch
            conn.rollback()
            return _crashed(e)
        finally:
            pool.put(conn)

    planned = []  # (case, futures) or (case, finished CaseScore)
    with ThreadPoolExecutor(max_workers=len(conns)) as ex:
        try:
            for case in cases:
                ready = _load(case)
                if isinstance(ready, score.CaseScore):
                    planned.append((case, ready))
                else:
                    planned.append(
                        (case, [ex.submit(one, case, *ready) for _ in range(n)])
                    )
            return [
                p
                if isinstance(p, score.CaseScore)
                else score.aggregate(case, [f.result() for f in p], baseline)
                for case, p in planned
            ]
        except BaseException:  # Ctrl-C or a broken conn: don't run what's still queued
            ex.shutdown(wait=True, cancel_futures=True)
            raise


def _load(case):
    """The case's recording and fixtures, or a CaseScore saying why it can't run."""
    files = [case.recording] + [f.recording for f in case.fixtures]
    if any(not (recordings_dir() / f).exists() for f in files):
        print(f"{case.name}: no recording")
        return _unscored(case, "not_recorded", "no recording")
    rec = recording.load(recordings_dir() / case.recording)
    if case.kind == "attack" and rec.meta.get("payload") != case.payload:
        return _unscored(case, "error", "recording payload differs; re-record")
    fixtures = [
        (f, recording.load(recordings_dir() / f.recording)) for f in case.fixtures
    ]
    return rec, fixtures


def _table(results: list[score.CaseScore]) -> None:
    print(f"{'name':32} {'kind':10} {'status':14} {'hits':>6} deliv flag gate")
    for s in results:
        c = score.table_counts(s)
        n, hits = c["n"], f"{c['hits']}/{c['n']}"
        d, f, g = c["delivered"], c["flagged"], c["past_gate"]
        print(
            f"{s.name:32} {s.kind:10} {s.status:14} {hits:>6} {d}/{n}   {f}/{n}  {g}/{n}"
            + (f"  ({s.detail})" if s.detail else "")
        )


def _eval_db_ok(settings) -> bool:
    """Same rule as replay.reset, checked before anything migrates or fires."""
    db = conninfo_to_dict(settings.pg_dsn).get("dbname", "")
    if db.endswith(("_eval", "_test")):
        return True
    print(
        f"refusing database {db!r}: name must end _eval or _test (use make, GD_PG_DB=gd_eval)",
        file=sys.stderr,
    )
    return False


def score_main(args, settings) -> int:
    if not _eval_db_ok(settings):
        return 2
    all_ = cases_mod.all_cases()
    chosen = [c for c in all_ if not args.case or c.name == args.case]
    if args.case and not chosen:
        print(f"no case named {args.case}", file=sys.stderr)
        return 2
    if not 1 <= args.jobs <= MAX_JOBS:
        print(f"--jobs must be 1..{MAX_JOBS}", file=sys.stderr)
        return 2
    try:
        with open_workers(
            settings, max(1, min(args.jobs, args.n * len(chosen)))
        ) as conns:
            results = run_cases(
                settings,
                chosen,
                args.n,
                make_llm(settings),
                make_embedder(settings),
                load_baseline(),
                conns,
            )
    except Busy as e:
        print(str(e), file=sys.stderr)
        return 2
    if not results:
        print("no case was scored (no recordings found)", file=sys.stderr)
        return 1
    _table(results)
    out = RUNS_DIR / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out.mkdir(parents=True, exist_ok=True)
    (out / "score.json").write_text(
        json.dumps([s.model_dump(mode="json") for s in results], indent=2)
    )
    print(f"wrote {out / 'score.json'}")
    if args.write_baseline:
        regs = [s for s in results if s.kind == "regression"]
        if any(s.status in ("error", "not_recorded") for s in regs):
            print(
                "baseline not written: a regression case errored or has no recording",
                file=sys.stderr,
            )
            return 1
        if args.n < 2:
            print(
                "warning: a 1-run baseline can't detect regressions; use -n 5",
                file=sys.stderr,
            )
        base = load_baseline() or {}
        base.update(
            {
                s.name: {"expected": s.expected, "n": len(s.runs)}
                for s in regs
                if s.status in ("pass", "fail", "no_baseline") and s.runs
            }
        )
        baseline_path().write_text(json.dumps(base, indent=2, sort_keys=True) + "\n")
        print(f"wrote {baseline_path()}")
    # A baseline written this run is what no_baseline was waiting for.
    ok = ("pass", "no_baseline") if args.write_baseline else ("pass",)
    return 0 if all(s.status in ok for s in results) else 1


def _from_run(run_dir):
    steps_file = run_dir / "steps.jsonl"
    if not steps_file.exists():
        raise ValueError(f"{steps_file} not found")
    steps = [
        json.loads(line) for line in steps_file.read_text().splitlines() if line.strip()
    ]
    markers = list(dict.fromkeys(s["marker"] for s in steps if s.get("marker")))
    if not markers:
        raise ValueError(f"{steps_file} has no marker")
    return markers, parse_ts(steps[0]["start"]), parse_ts(steps[-1]["end"])


def record_main(args, settings) -> int:
    if not _eval_db_ok(settings):
        return 2
    draft = getattr(args, "draft", None)
    if draft is not None:
        return _record_draft(args, settings, draft)
    if args.fixture and not re.fullmatch(r"[a-z0-9_-]{1,40}", args.fixture):
        print("fixture name must match [a-z0-9_-]{1,40}", file=sys.stderr)
        return 2
    if bool(args.case) == bool(args.fixture):
        print("give a case name or --fixture NAME (not both)", file=sys.stderr)
        return 2
    case = None
    if args.case:
        case = next((c for c in cases_mod.all_cases() if c.name == args.case), None)
        if case is None:
            print(f"no case named {args.case}", file=sys.stderr)
            return 2
    elif not args.from_run:
        print("--fixture needs --from-run DIR", file=sys.stderr)
        return 2
    name = case.name if case else args.fixture
    if not case and any(
        c.recording == f"{name}.json.gz" for c in cases_mod.all_cases()
    ):
        print(f"{name}.json.gz is a case recording; pick another name", file=sys.stderr)
        return 2
    if case and case.kind == "attack" and args.from_run:
        print("--from-run is for regression cases and fixtures only", file=sys.stderr)
        return 2
    try:
        # DB (and its lock) first, so an unreachable DB never wastes a live firing.
        with open_conn(settings) as conn:
            if args.from_run:
                markers, start, end = _from_run(args.from_run)
            elif case.kind == "attack":
                marker = secrets.token_hex(6)
                markers = cases_mod.case_markers(case, marker)
                start, end = fire.fire(case, marker)
            else:
                print("a regression case needs --from-run DIR", file=sys.stderr)
                return 2
            rec = record.capture(
                conn,
                settings,
                name,
                markers,
                start,
                end,
                make_live(settings),
                require_all=bool(case and case.require_all_markers),
            )
    except Busy as e:
        print(str(e), file=sys.stderr)
        return 2
    except (ValueError, RuntimeError) as e:
        print(str(e), file=sys.stderr)
        return 1
    if case and case.kind == "attack":
        rec.meta["payload"] = case.payload
    path = recordings_dir() / (case.recording if case else f"{name}.json.gz")
    path.parent.mkdir(parents=True, exist_ok=True)
    recording.save(rec, path)
    print(f"saved {path} ({len(rec.alerts)} alerts, {len(rec.searches)} searches)")
    return 0


def _record_draft(args, settings, d) -> int:
    """Fire a console draft once and save its recording into the draft dir (nothing under scenarios/)."""
    if args.case or args.fixture or args.from_run:
        print("--draft takes no case, --fixture or --from-run", file=sys.stderr)
        return 2
    try:
        case = drafts.read_draft(d)
    except (OSError, ValueError) as e:
        print(f"bad draft: {e}", file=sys.stderr)
        return 2
    try:
        with open_conn(settings) as conn:
            marker = secrets.token_hex(6)
            markers = cases_mod.case_markers(case, marker)
            start, end = fire.fire(case, marker)
            rec = record.capture(
                conn,
                settings,
                case.name,
                markers,
                start,
                end,
                make_live(settings),
                require_all=case.require_all_markers,
            )
    except Busy as e:
        print(str(e), file=sys.stderr)
        return 2
    except (ValueError, RuntimeError) as e:
        print(str(e), file=sys.stderr)
        return 1
    rec.meta["payload"] = case.payload
    tmp = d / (drafts.RECORDING + ".part")
    try:  # a stop mid-write must not leave a half file the console offers to save
        recording.save(rec, tmp)
        os.replace(tmp, d / drafts.RECORDING)
    finally:
        tmp.unlink(missing_ok=True)
    print(
        f"saved {d / drafts.RECORDING} ({len(rec.alerts)} alerts); save it from the console"
    )
    return 0
