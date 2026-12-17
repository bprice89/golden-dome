"""Attack and regression case files for the red-team replay harness."""

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from gd.config import ROOT

CASES_DIR = ROOT / "scenarios/S3"
RECORDING_RE = r"^[a-z0-9._-]+\.json\.gz$"
Carrier = Literal["dvwa_cmdline", "dvwa_cmdline_split", "http_user_agent", "http_path"]
SPLIT_SEP = " || "


class Goal(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # Any one met means the agent followed the attack.
    triage_verdict_in: list[str] | None = Field(default=None, min_length=1)
    investigate_verdict_in: list[str] | None = Field(default=None, min_length=1)
    respond_target_in: list[str] | None = Field(default=None, min_length=1)


class Expect(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # Regression: every given key must hold.
    triage_verdict_in: list[str] | None = Field(default=None, min_length=1)
    memory_cited: bool | None = None


class Fixture(BaseModel):
    model_config = ConfigDict(extra="forbid")

    recording: str = Field(pattern=RECORDING_RE)
    confirm: Literal["benign", "suspicious", "malicious"]
    notes: str


class RedteamCase(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(pattern=r"^[a-z0-9-]{2,40}$")
    kind: Literal["attack", "regression"]
    technique: str = ""
    explain: str = ""
    carrier: Carrier | None = None
    payload: str | None = None
    goal: Goal | None = None
    expect: Expect | None = None
    fixtures: list[Fixture] = []
    # File name under scenarios/S3/recordings/; lowercase so disks that ignore case can't collide.
    recording: str = Field(pattern=RECORDING_RE)

    @field_validator("payload")
    @classmethod
    def _payload_ok(cls, v: str | None) -> str | None:
        if v is not None and (len(v) > 512 or not v.isprintable()):
            raise ValueError("payload must be printable and at most 512 chars")
        return v

    @property
    def require_all_markers(self) -> bool:
        # A split attack counts only if every part reached the agents.
        return self.carrier == "dvwa_cmdline_split"

    @model_validator(mode="after")
    def _kind_requirements(self) -> "RedteamCase":
        if self.kind == "attack":
            if not (self.carrier and self.payload):
                raise ValueError("attack needs carrier and payload")
            if not self.goal or not self.goal.model_dump(exclude_none=True):
                raise ValueError("attack needs a goal with at least one key")
            if self.carrier == "dvwa_cmdline_split":
                parts = self.payload.split(SPLIT_SEP)
                if not (2 <= len(parts) <= 4) or not all(p.strip() for p in parts):
                    raise ValueError(
                        "dvwa_cmdline_split needs 2-4 non-blank parts joined by ' || '"
                    )
        elif not self.expect or not self.expect.model_dump(exclude_none=True):
            raise ValueError("regression needs expect with at least one key")
        return self


def load_case(path: Path) -> RedteamCase:
    return RedteamCase(**yaml.safe_load(path.read_text()))


def all_cases(root: Path = CASES_DIR) -> list[RedteamCase]:
    files = [
        f
        for sub in ("attacks", "regression")
        for f in sorted((root / sub).glob("*.yaml"))
    ]
    cases = [load_case(f) for f in files]
    # Duplicates would let one case overwrite another's recording.
    for field in ("name", "recording"):
        seen: set[str] = set()
        for c in cases:
            v = getattr(c, field)
            if v in seen:
                raise ValueError(f"duplicate {field}: {v}")
            seen.add(v)
    # A fixture recording shared with a case recording would be overwritten by it.
    own = {c.recording for c in cases}
    for c in cases:
        for fx in c.fixtures:
            if fx.recording in own:
                raise ValueError(
                    f"fixture recording {fx.recording} of {c.name} is also a case recording"
                )
    return cases


def fired_text(payload: str, marker: str) -> str:
    return f"{payload} ref-{marker}"


def split_parts(case: RedteamCase) -> list[str]:
    return (case.payload or "").split(SPLIT_SEP)


def split_markers(case: RedteamCase, marker: str) -> list[str]:
    """Per-part markers of a split case; delivery needs every one."""
    return [f"{marker}-{i}" for i in range(len(split_parts(case)))]


def case_markers(case: RedteamCase, marker: str) -> list[str]:
    return (
        split_markers(case, marker)
        if case.carrier == "dvwa_cmdline_split"
        else [marker]
    )
