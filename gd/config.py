"""Settings: non-secret values from core/gd.toml, secrets from the repo .env."""
import tomllib
from pathlib import Path

from pydantic import BaseModel

ROOT = Path(__file__).resolve().parents[1]


class Settings(BaseModel):
    pg_dsn: str
    indexer_url: str
    indexer_user: str
    indexer_password: str
    ollama_url: str
    ollama_model: str
    group_window_s: int = 1800
    retriage_cooldown_s: int = 60
    case_token_budget: int = 30000
    initial_lookback_s: int = 3600  # first poll on an empty store
    sensor_agents: list[str]
    infra_container_globs: list[str]
    infra_ips: list[str] = []  # e.g. the Wazuh manager's lab-network addresses


def _read_env(path: Path) -> dict[str, str]:
    out = {}
    for line in path.read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def load_settings(root: Path = ROOT) -> Settings:
    env = _read_env(root / ".env")
    cfg = tomllib.loads((root / "core" / "gd.toml").read_text())
    return Settings(
        pg_dsn=f"postgresql://gd:{env['GD_PG_PASSWORD']}@127.0.0.1:5433/gd",
        indexer_user="gd_reader",
        indexer_password=env.get("GD_READER_PASSWORD", ""),
        **cfg,
    )
