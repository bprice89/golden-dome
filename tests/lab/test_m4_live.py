"""M4 end to end on the live lab: S1 holds after step 1, the agent proposes containing gd-dvwa, a human
approves (via the mission control route), the attack fails at its next step, and Undo restores dvwa."""
import json
import os
import subprocess
import threading
import time
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from conftest import vm
from gd.config import load_settings
from gd.mission.app import create_app
from gd.orchestrator import default_handlers, run_poller, run_worker
from gd.store.db import connect, ensure_database, migrate, set_mission_password

pytestmark = [pytest.mark.lab, pytest.mark.llm, pytest.mark.core, pytest.mark.slow]
ROOT = Path(__file__).resolve().parents[2]
OK = {"x-gd-action": "1", "origin": "http://127.0.0.1:8900"}
LAB_NETS = {"gd-attacker", "gd-dmz", "gd-internal"}


def _wait(pred, timeout_s: float, what: str, every: float = 5):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        v = pred()
        if v:
            return v
        time.sleep(every)
    pytest.fail(f"timed out after {timeout_s}s waiting for {what}")


def _dvwa_nets() -> set[str]:
    out = vm("sudo docker inspect gd-dvwa --format '{{json .NetworkSettings.Networks}}'").stdout
    return set(json.loads(out)) & LAB_NETS


@pytest.fixture(scope="module")
def live():
    mp = pytest.MonkeyPatch()
    mp.setenv("GD_PG_DB", "gd_m4_test")  # own DB: it truncates; the live board's DB is untouched
    s = load_settings()
    ensure_database(s)
    conn = connect(s)
    migrate(conn)
    tables = [r["tablename"] for r in conn.execute(
        "SELECT tablename FROM pg_tables WHERE schemaname='public' AND tablename <> 'schema_migrations'")]
    conn.execute("TRUNCATE " + ", ".join(tables) + " RESTART IDENTITY CASCADE")
    conn.execute("INSERT INTO connector_state VALUES ('wazuh', %s)",
                 (vm("date -u +%Y-%m-%dT%H:%M:%S.%3NZ").stdout.strip(),))  # only this run's alerts
    pw = os.urandom(12).hex()
    set_mission_password(conn, pw)
    conn.commit()
    from psycopg.conninfo import make_conninfo
    ms = s.model_copy(update={"mission_dsn": make_conninfo(s.mission_dsn, password=pw)})
    stop = threading.Event()
    threads = [threading.Thread(target=run_poller, args=(s, stop), kwargs={"interval_s": 5}, daemon=True),
               threading.Thread(target=run_worker, args=(s, default_handlers(s), stop), daemon=True)]
    for t in threads:
        t.start()
    yield conn, TestClient(create_app(ms), base_url="http://127.0.0.1:8900")
    stop.set()
    for t in threads:
        t.join(timeout=30)
    conn.close()
    mp.undo()


def test_s1_contained_after_approval_and_undo_restores(live, tmp_path):
    conn, client = live
    assert _dvwa_nets() == LAB_NETS, "start from a connected dvwa"
    run_dir = tmp_path / "s1"
    s1 = subprocess.Popen(["bash", "scenarios/S1/run.sh"], cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, env={**os.environ, "GD_RUN_DIR": str(run_dir),
                                          "S1_HOLD_AFTER": "initial_access"})
    act = None
    try:
        _wait(lambda: (run_dir / "hold").exists(), 300, "S1 to hold after step 1")

        def proposal():
            conn.rollback()
            return conn.execute(
                "SELECT a.* FROM actions a WHERE a.status = 'proposed' AND a.target = 'gd-dvwa' "
                "AND a.kind IN ('isolate_container', 'pause_container') ORDER BY a.id LIMIT 1").fetchone()
        act = _wait(proposal, 540, "an agent proposal to contain gd-dvwa", every=10)
        assert act["proposed_by"] == "agent" and act["cited"]

        r = client.post(f"/api/action/{act['id']}/approve", json={}, headers=OK)
        assert r.status_code == 200 and r.json()["status"] == "executed", r.text
        if act["kind"] == "isolate_container":
            assert _dvwa_nets() == set()

        (run_dir / "hold").unlink()
        out, _ = s1.communicate(timeout=300)
        assert s1.returncode != 0, out
        steps = [json.loads(x)["name"] for x in (run_dir / "steps.jsonl").read_text().splitlines()]
        assert steps == ["initial_access"], (steps, out)  # the attack got no further than step 1
    finally:
        if s1.poll() is None:
            s1.kill()
        # Always restore dvwa, even when an assertion above failed.
        undo = client.post(f"/api/action/{act['id']}/undo", json={}, headers=OK) if act else None

    assert undo.status_code == 200 and undo.json()["status"] == "undone", undo.text
    assert _dvwa_nets() == LAB_NETS
    assert vm("sudo docker inspect gd-dvwa --format '{{.State.Status}}'").stdout.strip() == "running"
