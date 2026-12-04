from psycopg.conninfo import conninfo_to_dict

from gd.config import load_settings

TOML = ('indexer_url = "x"\nollama_url = "x"\nollama_model = "x"\n'
        'sensor_agents = []\ninfra_container_globs = []\n')


def test_dsn_survives_special_chars_in_password(tmp_path, monkeypatch):
    (tmp_path / "core").mkdir()
    (tmp_path / "core" / "gd.toml").write_text(TOML)
    pw = "p@ss:w/rd#1 '\\"
    (tmp_path / ".env").write_text(f"GD_PG_PASSWORD={pw}\n")
    monkeypatch.setenv("GD_PG_DB", "gd_test")
    d = conninfo_to_dict(load_settings(tmp_path).pg_dsn)
    assert (d["password"], d["dbname"], d["host"], d["port"], d["user"]) == (pw, "gd_test", "127.0.0.1", "5433", "gd")
