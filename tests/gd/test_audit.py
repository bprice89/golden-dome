import pytest

from gd.store import audit

pytestmark = pytest.mark.core


def test_chain_verifies(conn):
    for i in range(3):
        audit.append(conn, "test", "thing.done", {"i": i})
    conn.commit()
    assert audit.verify_chain(conn) == (True, None)


def test_tamper_detected(conn):
    for i in range(3):
        audit.append(conn, "test", "thing.done", {"i": i})
    conn.execute("UPDATE audit_log SET payload = '{}' WHERE id = 2")
    conn.commit()
    assert audit.verify_chain(conn) == (False, 2)


def test_deleted_row_detected(conn):
    for i in range(3):
        audit.append(conn, "test", "thing.done", {"i": i})
    conn.execute("DELETE FROM audit_log WHERE id = 2")
    conn.commit()
    assert audit.verify_chain(conn) == (False, 3)


def test_chain_verifies_in_any_session_timezone(conn):
    for i in range(2):
        audit.append(conn, "test", "thing.done", {"i": i})
    conn.commit()
    conn.execute("SET TIME ZONE 'America/New_York'")
    assert audit.verify_chain(conn) == (True, None)
