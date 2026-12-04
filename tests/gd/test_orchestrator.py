import threading
import time

import pytest

from gd.orchestrator import run_poller, run_worker
from helpers import falco

pytestmark = pytest.mark.core


class FakeConnector:
    name = "wazuh"

    def __init__(self, items):
        self.items = items

    def poll_alerts(self, since):
        yield from self.items


def test_orchestrator_end_to_end_with_fake_connector(conn, settings):
    stop = threading.Event()
    handled = []
    fake = FakeConnector([(falco("gd-dvwa", 0), {}), (falco("gd-dvwa", 1), {})])
    threads = [
        threading.Thread(target=run_poller, args=(settings, stop), kwargs={"connector": fake, "interval_s": 0.2}),
        threading.Thread(target=run_worker, args=(settings, {"triage": lambda c, j: handled.append(j.case_id)}, stop),
                         kwargs={"idle_s": 0.2}),
    ]
    for t in threads:
        t.start()
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and not handled:
        time.sleep(0.1)
    stop.set()
    t0 = time.monotonic()
    for t in threads:
        t.join(timeout=5)
    assert time.monotonic() - t0 < 5 and not any(t.is_alive() for t in threads)
    conn.rollback()
    assert conn.execute("SELECT count(*) AS n FROM alerts").fetchone()["n"] == 2
    assert conn.execute("SELECT count(*) AS n FROM cases").fetchone()["n"] == 1
    assert conn.execute("SELECT status FROM jobs").fetchone()["status"] == "done"


def test_worker_failure_is_recorded(conn, settings):
    from gd.pipeline.ingest import ingest_findings
    ingest_findings(conn, [(falco("gd-dvwa"), {})], settings)
    stop = threading.Event()

    def boom(c, j):
        stop.set()
        raise RuntimeError("handler broke")
    run_worker(settings, {"triage": boom}, stop, idle_s=0.1)
    conn.rollback()
    row = conn.execute("SELECT status, last_error FROM jobs").fetchone()
    assert row["status"] == "pending" and "handler broke" in row["last_error"]
