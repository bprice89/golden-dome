"""M2.5 acceptance: during a real S1 run, mission control shows cases, verdicts, attack paths and full coverage."""
import subprocess
import threading
import time

import pytest
from psycopg.conninfo import conninfo_to_dict
from starlette.testclient import TestClient

from conftest import vm
from gd.config import load_settings
from gd.connectors.wazuh import WazuhConnector
from gd.mission.app import create_app
from gd.mission.lab import LabInspector
from gd.orchestrator import default_handlers, run_poller, run_worker
from gd.store.db import connect, ensure_database, migrate, set_mission_password
from test_s1 import ROOT, RUN_SCRIPT

pytestmark = [pytest.mark.lab, pytest.mark.llm, pytest.mark.core, pytest.mark.slow]
TIMEOUT_S = 600


def test_mission_control_shows_s1_live(monkeypatch):
    monkeypatch.setenv("GD_PG_DB", "gd_s1_test")  # own DB: it truncates, and may run alongside unit tests
    s = load_settings()
    ensure_database(s)
    conn = connect(s)
    assert conn.execute("SELECT current_database() AS d").fetchone()["d"] == "gd_s1_test"
    migrate(conn)
    set_mission_password(conn, conninfo_to_dict(s.mission_dsn)["password"])  # role is cluster-wide: same password
    conn.execute("TRUNCATE alerts, entities, alert_entities, cases, case_alerts, jobs, agent_steps, audit_log, "
                 "connector_state RESTART IDENTITY CASCADE")
    conn.execute("INSERT INTO connector_state VALUES ('wazuh', %s)",
                 (vm("date -u +%Y-%m-%dT%H:%M:%S.%3NZ").stdout.strip(),))  # only this run's alerts
    conn.commit()

    app = create_app(s, LabInspector(), WazuhConnector(s.indexer_url, s.indexer_user, s.indexer_password))
    api = TestClient(app, base_url="http://127.0.0.1")

    stop = threading.Event()
    threads = [threading.Thread(target=run_poller, args=(s, stop), kwargs={"interval_s": 5}, daemon=True),
               threading.Thread(target=run_worker, args=(s, default_handlers(s), stop), daemon=True)]
    for t in threads:
        t.start()
    last = {}
    try:
        assert subprocess.run(["bash", str(RUN_SCRIPT)], cwd=ROOT).returncode == 0
        deadline = time.monotonic() + TIMEOUT_S
        while time.monotonic() < deadline:
            rs = [api.get(p) for p in ("/api/cases", "/api/paths", "/api/coverage")]
            last = {r.url.path: r.json() for r in rs}
            if any(r.status_code != 200 for r in rs):  # a transient 502 (indexer, lab ssh): poll again
                time.sleep(10)
                continue
            cases, paths, cov = (r.json() for r in rs)
            named = [c for c in cases if any(t in " ".join(c["entities"]) for t in ("gd-dvwa", "gd-ssh"))]
            if (named and all(c["verdict"] in ("suspicious", "malicious") for c in named)
                    # Only host logs carry a lab src_ip today (sshd on gd-ssh). kali->dvwa needs network-sensor
                    # alerts in the store (M3), so this pins dvwa->ssh.
                    and any((e["src"], e["dst"]) == ("gd-dvwa", "gd-ssh") for e in paths)
                    and cov["total"] and cov["caught"] == cov["total"] and cov["median_ttt_s"] is not None):
                break
            time.sleep(10)
        else:
            pytest.fail(f"mission control never showed the full S1 picture within {TIMEOUT_S}s: {last}")
    finally:
        stop.set()
        for t in threads:
            t.join(timeout=30)
