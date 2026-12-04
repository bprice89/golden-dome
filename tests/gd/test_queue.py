import time

import pytest

from gd import queue
from gd.store.db import connect

pytestmark = pytest.mark.core


def new_case(conn) -> int:
    return conn.execute("INSERT INTO cases (last_seen, severity_id, title) VALUES (now(), 1, 't') RETURNING id"
                        ).fetchone()["id"]


def test_enqueue_coalesces(conn):
    c = new_case(conn)
    assert queue.enqueue(conn, "triage", c) is not None
    assert queue.enqueue(conn, "triage", c) is None
    conn.commit()
    assert conn.execute("SELECT count(*) AS n FROM jobs").fetchone()["n"] == 1


def test_two_workers_never_share_a_job(conn, settings):
    c = new_case(conn)
    queue.enqueue(conn, "triage", c)
    conn.commit()
    a, b = connect(settings), connect(settings)
    try:
        ja = queue.claim(a, ["triage"])  # a's transaction still open
        jb = queue.claim(b, ["triage"])
        assert ja is not None and jb is None
    finally:
        a.close(), b.close()


def test_not_before_respected(conn):
    c = new_case(conn)
    conn.execute("INSERT INTO jobs (kind, case_id, not_before) VALUES ('triage', %s, now() + interval '1 hour')", (c,))
    conn.commit()
    assert queue.claim(conn, ["triage"]) is None


def test_expired_lease_reclaimed(conn):
    c = new_case(conn)
    queue.enqueue(conn, "triage", c)
    conn.commit()
    j1 = queue.claim(conn, ["triage"], lease_s=1)
    conn.commit()  # worker "dies": never completes
    time.sleep(2)
    j2 = queue.claim(conn, ["triage"])
    assert j2 is not None and j2.id == j1.id and j2.attempts == 2


def test_complete_marks_done(conn):
    c = new_case(conn)
    queue.enqueue(conn, "triage", c)
    j = queue.claim(conn, ["triage"])
    queue.complete(conn, j.id)
    conn.commit()
    assert conn.execute("SELECT status FROM jobs").fetchone()["status"] == "done"
    assert queue.claim(conn, ["triage"]) is None


def test_fail_backoff_then_dead(conn):
    c = new_case(conn)
    queue.enqueue(conn, "triage", c)
    conn.commit()
    for i in range(3):
        conn.execute("UPDATE jobs SET not_before = now()")
        j = queue.claim(conn, ["triage"])
        assert j is not None, i
        queue.fail(conn, j.id, f"boom {i}")
        conn.commit()
    row = conn.execute("SELECT status, attempts, last_error FROM jobs").fetchone()
    assert (row["status"], row["attempts"], row["last_error"]) == ("dead", 3, "boom 2")


def test_fail_superseded_by_newer_pending(conn):
    # New alerts enqueued a fresh triage while this one ran; retrying would collide with it.
    c = new_case(conn)
    queue.enqueue(conn, "triage", c)
    j = queue.claim(conn, ["triage"])
    assert queue.enqueue(conn, "triage", c) is not None
    queue.fail(conn, j.id, "boom")
    conn.commit()
    assert {r["status"] for r in conn.execute("SELECT status FROM jobs")} == {"done", "pending"}


def test_expired_lease_reclaims_stop_at_max_attempts(conn):
    # A job that keeps killing its worker must not be retried forever.
    c = new_case(conn)
    queue.enqueue(conn, "triage", c)
    conn.commit()
    for i in range(3):
        assert queue.claim(conn, ["triage"]) is not None, i
        conn.execute("UPDATE jobs SET locked_until = now() - interval '1 second'")
        conn.commit()
    assert queue.claim(conn, ["triage"]) is None
    conn.commit()
    assert conn.execute("SELECT status FROM jobs").fetchone()["status"] == "dead"


def test_fail_races_with_uncommitted_enqueue(conn, settings):
    # fail() can't see a pending sibling another transaction hasn't committed yet; it must not crash.
    import threading
    c = new_case(conn)
    queue.enqueue(conn, "triage", c)
    conn.commit()
    j = queue.claim(conn, ["triage"])
    conn.commit()
    other = connect(settings)
    queue.enqueue(other, "triage", c)  # uncommitted pending job for the same case
    errs = []

    def do_fail():
        try:
            queue.fail(conn, j.id, "boom")
            conn.commit()
        except Exception as e:
            errs.append(e)
    t = threading.Thread(target=do_fail)
    t.start()
    time.sleep(0.5)
    other.commit()
    t.join(5)
    other.close()
    assert not errs, errs
    assert {r["status"] for r in conn.execute("SELECT status FROM jobs")} == {"done", "pending"}
