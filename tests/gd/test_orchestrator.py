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


class CursorConnector:
    """Returns stored items with time >= since - overlap, like the indexer does, and records `since`."""
    name = "wazuh"

    def __init__(self, overlap_s=120):
        self.items, self.sinces, self.overlap = [], [], overlap_s

    def poll_alerts(self, since):
        from datetime import timedelta
        self.sinces.append(since)
        yield from [(f, r) for f, r in self.items if f.time >= since - timedelta(seconds=self.overlap)]


def _wait(pred, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return True
        time.sleep(0.1)
    return False


def _count(conn, sql):
    conn.rollback()
    return conn.execute(sql).fetchone()["n"]


def test_each_alert_stored_once_across_polls(conn, settings):
    # Review Focus 1: overlap re-reads A on poll 2; late-indexed B (older than the cursor) still lands once.
    from helpers import T0
    c = CursorConnector()
    a, b = falco("gd-dvwa", 10), falco("gd-dvwa", 9.5)
    c.items = [(a, {})]
    stop = threading.Event()
    t = threading.Thread(target=run_poller, args=(settings, stop), kwargs={"connector": c, "interval_s": 0.2})
    conn.execute("INSERT INTO connector_state VALUES ('wazuh', %s)", (T0,))
    conn.commit()
    t.start()
    try:
        assert _wait(lambda: _count(conn, "SELECT count(*) AS n FROM alerts") == 1)
        c.items.append((b, {}))
        assert _wait(lambda: _count(conn, "SELECT count(*) AS n FROM alerts") == 2)
        n = len(c.sinces)
        assert _wait(lambda: len(c.sinces) > n + 1)
    finally:
        stop.set()
        t.join(5)
    assert c.sinces[0] == T0 and c.sinces[-1] == a.time  # poller passes the stored cursor
    assert _count(conn, "SELECT count(*) AS n FROM alerts") == 2
    assert _count(conn, "SELECT count(DISTINCT uid) AS n FROM alerts") == 2


def _kill_other_sessions(conn):
    n = len(conn.execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = "
                         "current_database() AND application_name IN ('gd-poller', 'gd-worker')").fetchall())
    conn.commit()
    assert n == 2


def test_threads_survive_database_restart(conn, settings):
    c = CursorConnector(overlap_s=10**6)
    c.items = [(falco("gd-dvwa", 0), {})]
    stop, handled = threading.Event(), []
    threads = [
        threading.Thread(target=run_poller, args=(settings, stop), kwargs={"connector": c, "interval_s": 0.2}),
        threading.Thread(target=run_worker, args=(settings, {"triage": lambda cn, j: handled.append(j.id)}, stop),
                         kwargs={"idle_s": 0.2}),
    ]
    for t in threads:
        t.start()
    try:
        assert _wait(lambda: len(handled) == 1)
        _kill_other_sessions(conn)
        c.items.append((falco("gd-kali", 60), {}))  # new subject -> new case -> new job
        assert _wait(lambda: _count(conn, "SELECT count(*) AS n FROM alerts") == 2, 15), "poller died"
        assert _wait(lambda: len(handled) == 2, 15), "worker died"
    finally:
        stop.set()
        for t in threads:
            t.join(5)
    assert not any(t.is_alive() for t in threads)


def test_db_error_in_handler_is_recorded_not_stranded(conn, settings):
    # DeadlockDetected subclasses OperationalError but the connection is fine: record it and back off.
    import psycopg
    from gd.pipeline.ingest import ingest_findings
    ingest_findings(conn, [(falco("gd-dvwa"), {})], settings)
    stop = threading.Event()

    def deadlock(c, j):
        stop.set()
        raise psycopg.errors.DeadlockDetected("simulated")
    run_worker(settings, {"triage": deadlock}, stop, idle_s=0.1)
    conn.rollback()
    row = conn.execute("SELECT status, last_error FROM jobs").fetchone()
    assert row["status"] == "pending" and "DeadlockDetected" in row["last_error"]
