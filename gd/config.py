"""Settings: non-secret values from core/gd.toml, secrets from the repo .env."""
import os
import tomllib
from pathlib import Path

from psycopg.conninfo import make_conninfo
from pydantic import BaseModel, Field

ROOT = Path(__file__).resolve().parents[1]


class Settings(BaseModel):
    pg_dsn: str
    mission_dsn: str = ""  # read-only role gd_mission
    indexer_url: str
    indexer_user: str
    indexer_password: str
    ollama_url: str
    ollama_model: str
    group_window_s: int = 1800
    retriage_cooldown_s: int = 60
    case_token_budget: int = Field(30000, gt=0)  # triage tokens per case per budget_window_s
    budget_window_s: int = Field(3600, gt=0)
    executor_url: str = "http://127.0.0.1:8902"  # VM executor, Lima-forwarded; its key is not a setting
    executor_timeout_s: float = 60  # executor waits <=5 s for its lock, then <=4 docker calls of ~10 s each
    ollama_num_ctx: int = 16384     # explicit: the runtime default may silently truncate the prompt
    ollama_num_predict: int = Field(2048, gt=0)  # answer cap; largest seen ~950 tokens, a rambling payload can't hang an agent
    ollama_timeout_s: float = Field(300, gt=0)   # a capped answer at 4-way parallel stays well under this
    max_prompt_chars: int = 16000   # escape-heavy text measured ~0.78 tokens/char on qwen3:8b
    initial_lookback_s: int = 3600  # first poll on an empty store
    sensor_agents: list[str]
    infra_container_globs: list[str]
    infra_ips: list[str] = []  # e.g. the Wazuh manager's lab-network addresses
    investigate_delay_s: int = 60         # let archive events settle before gathering evidence
    investigate_cooldown_s: int = 300
    respond_delay_s: int = 0         # propose containment as soon as Investigate reports
    respond_cooldown_s: int = 300
    respond_token_budget: int = Field(30000, gt=0)  # per case per budget_window_s
    investigate_token_budget: int = 60000
    ollama_embed_model: str = "nomic-embed-text:v1.5"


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
        # GD_PG_DB lets tests use their own database; they truncate everything.
        pg_dsn=make_conninfo(host="127.0.0.1", port=5433, user="gd", password=env["GD_PG_PASSWORD"],
                             dbname=os.environ.get("GD_PG_DB", "gd")),
        mission_dsn=make_conninfo(host="127.0.0.1", port=5433, user="gd_mission",
                                  password=env.get("GD_MISSION_PASSWORD", ""), dbname=os.environ.get("GD_PG_DB", "gd")),
        indexer_user="gd_reader",
        indexer_password=env.get("GD_READER_PASSWORD", ""),
        **cfg,
    )
