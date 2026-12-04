import os

import pytest

os.environ["GD_PG_DB"] = "gd_test"  # before any load_settings(): fixtures truncate every table

from gd.config import load_settings  # noqa: E402
from gd.store.db import connect, ensure_database, migrate  # noqa: E402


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
