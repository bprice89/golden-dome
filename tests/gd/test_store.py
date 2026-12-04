import pytest

from gd.store.db import migrate

pytestmark = pytest.mark.core

TABLES = {"schema_migrations", "connector_state", "alerts", "entities", "alert_entities", "cases",
          "case_alerts", "agent_steps", "jobs", "audit_log"}


def test_migrate_idempotent(conn):
    assert migrate(conn) == []
    names = {r["table_name"] for r in conn.execute(
        "SELECT table_name FROM information_schema.tables WHERE table_schema='public'")}
    assert TABLES <= names


def test_alert_uid_unique(conn):
    for _ in range(2):
        conn.execute("INSERT INTO alerts (uid, source, time, severity_id, title, rule_id) "
                     "VALUES ('x', 'wazuh', now(), 1, 't', 'r') ON CONFLICT (uid) DO NOTHING")
    assert conn.execute("SELECT count(*) AS n FROM alerts").fetchone()["n"] == 1
