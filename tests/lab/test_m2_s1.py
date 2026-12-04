"""M2 end to end: real S1 attack -> Wazuh -> connector -> cases -> local-LLM triage."""
import json
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

import wazuh_client as wc
from conftest import vm
from gd.config import load_settings
from gd.orchestrator import default_handlers, run_poller, run_worker
from gd.store import audit
from gd.store.db import connect, ensure_database, migrate
from test_isolation import _nets
from gd.scenarios.s1 import build_query as _build_query
from test_s1 import EXPECTED, INDEX, ROOT, RUN_SCRIPT, _latest_run

import yaml

pytestmark = [pytest.mark.lab, pytest.mark.llm, pytest.mark.core, pytest.mark.slow]
S1_TARGETS = ["gd-dvwa", "gd-ssh"]  # any entity type naming these machines


def _hit_ids(index: str, query: dict) -> list[str]:
    e = wc._env()
    with wc._client(auth=(e["WAZUH_INDEXER_USER"], e["WAZUH_INDEXER_PASSWORD"])) as c:
        r = c.post(f"{wc.INDEXER}/{index}/_search", json={"query": query, "size": 20, "_source": False})
        r.raise_for_status()
        return [h["_id"] for h in r.json()["hits"]["hits"]]


def _wait(pred, timeout_s: float, what: str):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        v = pred()
        if v:
            return v
        time.sleep(10)
    pytest.fail(f"timed out after {timeout_s}s waiting for {what}")


def test_s1_grouped_and_triaged(monkeypatch):
    monkeypatch.setenv("GD_PG_DB", "gd_s1_test")  # own DB: it truncates, and may run alongside unit tests
    s = load_settings()
    ensure_database(s)
    conn = connect(s)
    assert conn.execute("SELECT current_database() AS d").fetchone()["d"] == "gd_s1_test"
    migrate(conn)
    conn.execute("TRUNCATE alerts, entities, alert_entities, cases, case_alerts, jobs, agent_steps, audit_log, "
                 "connector_state RESTART IDENTITY CASCADE")
    vm_now = vm("date -u +%Y-%m-%dT%H:%M:%S.%3NZ").stdout.strip()
    conn.execute("INSERT INTO connector_state VALUES ('wazuh', %s)", (vm_now,))  # only this run's alerts
    conn.commit()

    stop = threading.Event()
    threads = [threading.Thread(target=run_poller, args=(s, stop), kwargs={"interval_s": 5}, daemon=True),
               threading.Thread(target=run_worker, args=(s, default_handlers(s), stop), daemon=True)]
    for t in threads:
        t.start()
    try:
        assert subprocess.run(["bash", str(RUN_SCRIPT)], cwd=ROOT).returncode == 0
        steps = [json.loads(l) for l in _latest_run().read_text().splitlines() if l.strip()]
        spec = {st["name"]: st for st in yaml.safe_load(EXPECTED.read_text())["steps"]}
        dvwa_ip = _nets("gd-dvwa")["gd-internal"]

        # 1. Every alert-index S1 step reached the store through the connector.
        for st in steps:
            for item in (i for i in spec[st["name"]]["expect_any"] if i["index"] == "alerts"):
                q = _build_query(item, st["marker"], dvwa_ip)
                q["bool"]["filter"].append({"range": {"@timestamp": {"gte": st["start"]}}})
                uids = _wait(lambda: _hit_ids(INDEX["alerts"], q), 300, f"{st['name']} in Wazuh")
                _wait(lambda: conn.execute("SELECT 1 FROM alerts WHERE uid = ANY(%s)", (uids,)).fetchone()
                      or conn.rollback(), 120, f"{st['name']} ingested")

        def s1_cases():
            conn.rollback()
            return [r["case_id"] for r in conn.execute(
                "SELECT DISTINCT ca.case_id FROM case_alerts ca JOIN alert_entities ae ON ae.alert_id = ca.alert_id "
                "JOIN entities e ON e.id = ae.entity_id WHERE e.value = ANY(%s)", (S1_TARGETS,))]

        # 2. S1 activity sits in at most 2 cases (DVWA side, SSH side) until M3's asset graph links them.
        cases = s1_cases()
        assert 1 <= len(cases) <= 2, cases

        # 3. Each S1 case gets a valid triage suggestion that flags it.
        def triaged():
            conn.rollback()
            rows = conn.execute(
                "SELECT DISTINCT ON (case_id) case_id, output->>'verdict' AS v FROM agent_steps "
                "WHERE status = 'ok' AND case_id = ANY(%s) ORDER BY case_id, id DESC", (cases,)).fetchall()
            return rows if len(rows) == len(cases) else None
        rows = _wait(triaged, 600, "triage of every S1 case")
        assert all(r["v"] in ("suspicious", "malicious") for r in rows), rows
    finally:
        stop.set()
        for t in threads:
            t.join(timeout=30)

    conn.rollback()
    assert conn.execute("SELECT count(*) AS n FROM cases WHERE status <> 'open'").fetchone()["n"] == 0
    assert audit.verify_chain(conn) == (True, None)
