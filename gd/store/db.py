"""Postgres connection and forward-only SQL migrations."""
import sys
from pathlib import Path

import psycopg
import psycopg.conninfo
import psycopg.sql
from psycopg.rows import dict_row

from gd.config import Settings, load_settings

MIGRATIONS = Path(__file__).parent / "migrations"


def connect(settings: Settings, app: str = "gd") -> psycopg.Connection:
    return psycopg.connect(settings.pg_dsn, row_factory=dict_row, autocommit=False, application_name=app)


def ensure_database(settings: Settings) -> None:
    """Create the settings' database if missing (connects to the default `gd` db to do it)."""
    name = psycopg.conninfo.conninfo_to_dict(settings.pg_dsn)["dbname"]
    with psycopg.connect(psycopg.conninfo.make_conninfo(settings.pg_dsn, dbname="gd"), autocommit=True) as c:
        if not c.execute("SELECT 1 FROM pg_database WHERE datname = %s", (name,)).fetchone():
            c.execute(psycopg.sql.SQL("CREATE DATABASE {}").format(psycopg.sql.Identifier(name)))


def set_mission_password(conn: psycopg.Connection, password: str) -> None:
    conn.execute(psycopg.sql.SQL("ALTER ROLE gd_mission PASSWORD {}").format(psycopg.sql.Literal(password)))


def migrate(conn: psycopg.Connection) -> list[str]:
    """Apply unapplied migrations in filename order; returns the names applied."""
    conn.execute("CREATE TABLE IF NOT EXISTS schema_migrations (name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())")
    conn.execute("SELECT pg_advisory_xact_lock(4241)")  # one migrator at a time
    done = {r["name"] for r in conn.execute("SELECT name FROM schema_migrations")}
    applied = []
    for f in sorted(MIGRATIONS.glob("*.sql")):
        if f.name not in done:
            conn.execute(f.read_text())
            conn.execute("INSERT INTO schema_migrations (name) VALUES (%s)", (f.name,))
            applied.append(f.name)
    conn.commit()
    return applied


if __name__ == "__main__" and sys.argv[1:] == ["migrate"]:
    s = load_settings()
    with connect(s) as c:
        print("applied:", migrate(c) or "nothing")
        pw = psycopg.conninfo.conninfo_to_dict(s.mission_dsn).get("password")
        if pw:
            set_mission_password(c, pw)
            c.commit()
