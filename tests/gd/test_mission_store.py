import secrets

import psycopg
import pytest
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from psycopg.errors import InsufficientPrivilege
from psycopg.rows import dict_row

from gd.agents.triage import triage_case
from gd.store.db import set_mission_password
from test_triage import FakeLLM, make_case, note, step

pytestmark = pytest.mark.core


@pytest.fixture
def mission_conn(conn, settings):
    # The role is cluster-wide: reuse the real password so tests never change what the dashboard uses.
    pw = conninfo_to_dict(settings.mission_dsn).get("password") or secrets.token_hex(16)
    set_mission_password(conn, pw)
    conn.commit()
    c = psycopg.connect(make_conninfo(settings.mission_dsn, password=pw), row_factory=dict_row, autocommit=True)
    c.execute("SET default_transaction_read_only = off")  # prove the grants, not just read-only mode
    yield c
    c.close()


def test_mission_role_can_read(mission_conn):
    assert mission_conn.execute("SELECT count(*) AS n FROM cases").fetchone()["n"] == 0


@pytest.mark.parametrize("sql", ["INSERT INTO cases (id, last_seen, severity_id, title) VALUES (999999, now(), 1, 'x')",
                                 "DELETE FROM audit_log", "CREATE TABLE x (i int)"])
def test_mission_role_cannot_write(mission_conn, sql):
    with pytest.raises(InsufficientPrivilege):
        mission_conn.execute(sql)


def test_mission_role_cannot_create_temp_tables(mission_conn):
    with pytest.raises(InsufficientPrivilege):
        mission_conn.execute("CREATE TEMP TABLE t (i int)")


def test_future_tables_readable(conn, mission_conn):
    conn.execute("CREATE TABLE later_t (i int)")
    conn.commit()
    try:
        assert mission_conn.execute("SELECT count(*) AS n FROM later_t").fetchone()["n"] == 0
    finally:
        conn.execute("DROP TABLE later_t")
        conn.commit()


def test_triage_stores_exact_prompt(conn, settings):
    case_id, ids = make_case(conn, settings)
    llm = FakeLLM(note(ids))
    triage_case(conn, case_id, llm, settings)
    assert step(conn)["prompt"] == llm.calls[0][1]


def test_rejected_run_stores_prompt(conn, settings):
    case_id, ids = make_case(conn, settings)
    llm = FakeLLM(note(ids + [99999]))
    triage_case(conn, case_id, llm, settings)
    s = step(conn)
    assert s["status"] == "rejected" and s["prompt"] == llm.calls[0][1]


def test_budget_exceeded_stores_no_prompt(conn, settings):
    case_id, ids = make_case(conn, settings)
    conn.execute("INSERT INTO agent_steps (case_id, agent, status, input_tokens) VALUES (%s, 'triage', 'ok', 99999)",
                  (case_id,))
    triage_case(conn, case_id, FakeLLM(note(ids)), settings)
    s = step(conn)
    assert s["status"] == "budget_exceeded" and s["prompt"] is None


def test_fresh_sql_shared_with_cli():
    from gd import cases, cli
    assert cli.FRESH is cases.FRESH_SQL
