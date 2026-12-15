"""M3 schema: asset graph edges and analyst-confirmed case memory."""
import psycopg
import pytest

pytestmark = pytest.mark.core


def _cols(conn, table):
    return {r["column_name"]: r["data_type"] for r in conn.execute(
        "SELECT column_name, data_type FROM information_schema.columns WHERE table_name = %s", (table,))}


def test_m3_tables_exist(conn):
    assert {"src_entity_id", "dst_entity_id", "kind", "first_seen", "last_seen", "count",
            "evidence_alert_id"} <= set(_cols(conn, "entity_edges"))
    mem = _cols(conn, "memory")
    assert {"case_id", "verdict", "notes", "entities", "techniques", "titles", "signature", "embedding",
            "source", "confirmed_by", "confirmed_at", "repeat_benign"} <= set(mem)
    assert {"confirmed_verdict", "confirmed_at"} <= set(_cols(conn, "cases"))


def test_vector_768_roundtrip(conn):
    case = conn.execute("INSERT INTO cases (last_seen, severity_id, title) VALUES (now(), 2, 't') RETURNING id"
                        ).fetchone()["id"]
    v = "[" + ",".join(["0.1"] * 768) + "]"
    conn.execute("INSERT INTO memory (case_id, verdict, notes, entities, techniques, titles, signature, embedding, "
                 "source, confirmed_by, confirmed_at) VALUES (%s,'benign','n','{}','{}','{}','s',%s::vector,"
                 "'analyst','me',now())", (case, v))
    assert conn.execute("SELECT embedding <=> embedding AS d FROM memory").fetchone()["d"] == 0


def test_memory_rejects_bad_verdict_and_source(conn):
    case = conn.execute("INSERT INTO cases (last_seen, severity_id, title) VALUES (now(), 2, 't') RETURNING id"
                        ).fetchone()["id"]
    for verdict, source in (("unknown", "analyst"), ("benign", "model")):
        with pytest.raises(psycopg.errors.CheckViolation):
            with conn.transaction():
                conn.execute("INSERT INTO memory (case_id, verdict, notes, signature, source, confirmed_by, "
                             "confirmed_at) VALUES (%s,%s,'n','s',%s,'me',now())", (case, verdict, source))


def test_mission_role_can_select_memory_and_edges(conn, mission_settings):
    with psycopg.connect(mission_settings.mission_dsn) as m:
        m.execute("SELECT count(*) FROM memory").fetchone()
        m.execute("SELECT count(*) FROM entity_edges").fetchone()
        with pytest.raises(psycopg.Error):
            m.execute("INSERT INTO entity_edges (src_entity_id, dst_entity_id, kind, first_seen, last_seen) "
                      "VALUES (1, 1, 'x', now(), now())")


def test_m3_settings_defaults(settings):
    assert (settings.investigate_delay_s, settings.investigate_cooldown_s, settings.investigate_token_budget,
            settings.ollama_embed_model) == (60, 300, 60000, "nomic-embed-text:v1.5")
