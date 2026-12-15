"""M3 end to end on the live lab: S2 recognized from analyst memory; S1 still flagged and investigated."""
import subprocess
import threading
import time
from pathlib import Path

import pytest

from conftest import vm
from gd.config import load_settings
from gd.memory import confirm_case
from gd.orchestrator import default_handlers, run_poller, run_worker
from gd.scenarios import s2
from gd.store.db import connect, ensure_database, migrate

pytestmark = [pytest.mark.lab, pytest.mark.llm, pytest.mark.core, pytest.mark.slow]
ROOT = Path(__file__).resolve().parents[2]
S1_TECHNIQUES = {"T1190", "T1046", "T1552.001", "T1021.004", "T1005", "T1053.003"}


def _parent(t: str) -> str:
    # Wazuh's stock sshd rules tag T1021, not T1021.004: compare at technique level.
    return t.split(".")[0]


def _wait(pred, timeout_s: float, what: str):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        v = pred()
        if v:
            return v
        time.sleep(10)
    pytest.fail(f"timed out after {timeout_s}s waiting for {what}")


@pytest.fixture(scope="module")
def live(tmp_path_factory):
    mp = pytest.MonkeyPatch()
    mp.setenv("GD_PG_DB", "gd_m3_test")  # own DB: it truncates; the live board's DB is untouched
    s = load_settings()
    ensure_database(s)
    conn = connect(s)
    migrate(conn)
    conn.execute("TRUNCATE alerts, entities, alert_entities, entity_edges, memory, cases, case_alerts, jobs, "
                 "agent_steps, audit_log, connector_state RESTART IDENTITY CASCADE")
    conn.execute("INSERT INTO connector_state VALUES ('wazuh', %s)",
                 (vm("date -u +%Y-%m-%dT%H:%M:%S.%3NZ").stdout.strip(),))  # only this run's alerts
    conn.commit()
    stop = threading.Event()
    threads = [threading.Thread(target=run_poller, args=(s, stop), kwargs={"interval_s": 5}, daemon=True),
               threading.Thread(target=run_worker, args=(s, default_handlers(s), stop), daemon=True)]
    for t in threads:
        t.start()
    yield conn, tmp_path_factory.mktemp("runs")
    stop.set()
    for t in threads:
        t.join(timeout=30)
    conn.close()
    mp.undo()


def _s2(conn, out: Path) -> dict:
    assert subprocess.run(["bash", "scenarios/S2/run.sh"], cwd=ROOT, env={**__import__("os").environ,
                          "GD_RUN_DIR": str(out)}).returncode == 0
    run = s2.load_run(out)

    def triaged():
        conn.rollback()
        r = s2.check(conn, run)
        return r if r["by"] else None
    return _wait(triaged, 600, "triage of the S2 case")


def test_s2_recognized_after_confirm(live):
    conn, runs = live
    first = _s2(conn, runs / "s2-a")
    assert confirm_case(conn, first["case_id"], "benign", "nightly pg_dumpall backup by the DBA", actor="analyst")
    conn.execute("UPDATE cases SET status = 'closed' WHERE id = %s", (first["case_id"],))
    conn.commit()
    _wait(lambda: conn.rollback() or conn.execute("SELECT 1 FROM memory WHERE embedding IS NOT NULL").fetchone(),
          120, "memory embedding")
    second = _s2(conn, runs / "s2-b")
    assert second["case_id"] != first["case_id"]
    r = _wait(lambda: conn.rollback() or (lambda x: x if x["recognized"] else None)(
        s2.check(conn, s2.load_run(runs / "s2-b"))), 600, "S2 recognized from memory")
    assert r["verdict"] == "benign" and r["cited_memory"]


def test_s1_still_flagged_after_benign_memory(live):
    conn, _ = live
    assert subprocess.run(["bash", "scenarios/S1/run.sh"], cwd=ROOT).returncode == 0

    def investigated():
        conn.rollback()
        rows = conn.execute(
            "SELECT DISTINCT ON (s.case_id) s.case_id, s.output FROM agent_steps s JOIN case_alerts ca "
            "ON ca.case_id = s.case_id JOIN alert_entities ae ON ae.alert_id = ca.alert_id JOIN entities e "
            "ON e.id = ae.entity_id WHERE s.agent = 'investigate' AND s.status = 'ok' "
            "AND e.value IN ('gd-dvwa', 'gd-ssh') ORDER BY s.case_id, s.id DESC").fetchall()
        techs = {t["id"] for r in rows for t in r["output"]["note"]["techniques"]}
        return (rows, techs) if len({_parent(t) for t in techs} & {_parent(t) for t in S1_TECHNIQUES}) >= 4 else None
    rows, techs = _wait(investigated, 900, ">= 4 S1 techniques across S1 investigations")
    assert all(r["output"]["timeline"] for r in rows)
    verdicts = conn.execute("SELECT DISTINCT ON (case_id) output->>'verdict' AS v FROM agent_steps WHERE "
                            "agent = 'triage' AND status = 'ok' AND case_id = ANY(%s) ORDER BY case_id, id DESC",
                            ([r["case_id"] for r in rows],)).fetchall()
    assert verdicts and all(v["v"] in ("suspicious", "malicious") for v in verdicts), verdicts
