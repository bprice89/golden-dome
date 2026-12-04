import os

import pytest

os.environ["GD_PG_DB"] = "gd_test"  # before any load_settings(): fixtures truncate every table

from gd.config import load_settings  # noqa: E402
from gd.store.db import connect, ensure_database, migrate, set_mission_password  # noqa: E402


@pytest.fixture
def settings():
    return load_settings()


@pytest.fixture
def conn(settings):
    """Migrated test DB, emptied before each test (core tests only)."""
    ensure_database(settings)
    c = connect(settings)
    assert c.execute("SELECT current_database() AS d").fetchone()["d"].endswith("_test"), "refusing to truncate"
    migrate(c)
    tables = [r["tablename"] for r in c.execute(
        "SELECT tablename FROM pg_tables WHERE schemaname='public' AND tablename <> 'schema_migrations'")]
    if tables:
        c.execute("TRUNCATE " + ", ".join(tables) + " RESTART IDENTITY CASCADE")
    c.commit()
    yield c
    c.rollback()
    c.close()


@pytest.fixture
def mission_settings(conn, settings):
    """Settings whose mission_dsn logs in as gd_mission. Reuses the real password: the role is cluster-wide."""
    import secrets

    from psycopg.conninfo import conninfo_to_dict, make_conninfo
    pw = conninfo_to_dict(settings.mission_dsn).get("password") or secrets.token_hex(16)
    set_mission_password(conn, pw)
    conn.commit()
    return settings.model_copy(update={"mission_dsn": make_conninfo(settings.mission_dsn, password=pw)})
