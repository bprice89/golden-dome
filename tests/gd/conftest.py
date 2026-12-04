import pytest

from gd.config import load_settings
from gd.store.db import connect, migrate


@pytest.fixture
def settings():
    return load_settings()


@pytest.fixture
def conn(settings):
    """Migrated DB, emptied before each test (core tests only)."""
    c = connect(settings)
    migrate(c)
    tables = [r["tablename"] for r in c.execute(
        "SELECT tablename FROM pg_tables WHERE schemaname='public' AND tablename <> 'schema_migrations'")]
    if tables:
        c.execute("TRUNCATE " + ", ".join(tables) + " RESTART IDENTITY CASCADE")
    c.commit()
    yield c
    c.rollback()
    c.close()
