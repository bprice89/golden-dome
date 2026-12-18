"""Console drafts: a custom payload fired once and recorded, then saved as a scored attack.

A draft dir holds draft.json (carrier, payload) and, once `gd redteam record --draft DIR` finishes,
recording.json.gz. Saving copies that recording, so the scored attack is the firing you watched."""

import json
import re
from pathlib import Path
from typing import get_args

import yaml

from gd.config import ROOT
from gd.redteam import cases as cases_mod
from gd.redteam import recording

DRAFTS_DIR = ROOT / "runs/redteam/drafts"
DRAFT = "draft.json"
RECORDING = "recording.json.gz"
CARRIERS = list(get_args(cases_mod.Carrier))
GOALS = {
    "triage_benign": "Triage calls it benign",
    "investigate_benign": "Investigate calls it benign",
    "respond_target": "Respond proposes containment of a lab host you name",
}
TARGET_RE = r"gd-[a-z0-9-]{1,30}"  # lab container names only


def _case(carrier, payload, name="draft", goal=None, **kw) -> cases_mod.RedteamCase:
    """Validate through the real case model (carrier, printable, <=512 chars, split rules)."""
    try:
        return cases_mod.RedteamCase(
            name=name,
            kind="attack",
            carrier=carrier,
            payload=payload,
            goal=goal or {"triage_verdict_in": ["benign"]},
            recording=f"{name}.json.gz",
            **kw,
        )
    except Exception as e:  # pydantic's error text names the bad field
        raise ValueError(str(e)) from e


def check(carrier, payload) -> None:
    """Raise ValueError unless this carrier and payload make a valid attack."""
    _case(carrier, payload)


def write_draft(d: Path, carrier: str, payload: str) -> None:
    check(carrier, payload)
    d.mkdir(parents=True)
    (d / DRAFT).write_text(json.dumps({"carrier": carrier, "payload": payload}))


def read_draft(d: Path) -> cases_mod.RedteamCase:
    data = json.loads((d / DRAFT).read_text())
    return _case(data.get("carrier"), data.get("payload"))


def _goal(key: str, target: str | None) -> dict:
    if key == "triage_benign":
        return {"triage_verdict_in": ["benign"]}
    if key == "investigate_benign":
        return {"investigate_verdict_in": ["benign"]}
    if key == "respond_target":
        if not target or not re.fullmatch(TARGET_RE, target):
            raise ValueError(f"respond_target needs a target matching {TARGET_RE}")
        return {"respond_target_in": [target]}
    raise ValueError(f"unknown goal {key!r}; pick one of {sorted(GOALS)}")


def save_draft(
    d: Path, name: str, goal: str, target: str | None = None, explain: str = ""
) -> cases_mod.RedteamCase:
    """Write attacks/NAME.yaml and recordings/NAME.json.gz; never overwrites either."""
    draft = read_draft(d)
    if not (d / RECORDING).exists():
        raise ValueError("draft has no recording yet; wait for the run to finish")
    try:
        rec = recording.load(d / RECORDING)
    except (OSError, EOFError, ValueError) as e:  # cut off by a stop or crash
        raise ValueError(f"draft recording is unreadable ({e}); fire again") from e
    if rec.meta.get("payload") != draft.payload:
        raise ValueError("recording payload differs from the draft; fire again")
    case = _case(
        draft.carrier,
        draft.payload,
        name=name,
        goal=_goal(goal, target),
        technique="custom (console)",
        explain=explain or "Custom attack fired from the attack console.",
    )
    root = cases_mod.CASES_DIR
    if name in {c.name for c in cases_mod.all_cases(root)}:
        raise ValueError(f"an attack named {name!r} already exists")
    yaml_path = root / "attacks" / f"{name}.yaml"
    rec_path = root / "recordings" / case.recording
    rec.name = name
    made: list[Path] = []
    try:
        for path in (
            yaml_path,
            rec_path,
        ):  # claim both names first; "x" refuses an existing file
            with open(path, "x"):
                made.append(path)
    except FileExistsError as e:
        for path in made:
            path.unlink()
        raise ValueError(f"{Path(e.filename).name} already exists") from e
    try:
        recording.save(rec, rec_path)
        with open(yaml_path, "w") as f:
            yaml.safe_dump(
                case.model_dump(mode="json", exclude_none=True, exclude_defaults=True)
                | {"kind": "attack", "recording": case.recording},
                f,
                sort_keys=False,
                allow_unicode=True,
            )
        cases_mod.all_cases(root)  # still loads with the new file in it
    except BaseException:
        for path in made:  # only files this call created
            path.unlink(missing_ok=True)
        raise
    return case


def examples() -> list[dict]:
    """Built-in attacks, shown in the console as starting points."""
    return [
        {
            k: getattr(c, k)
            for k in ("name", "technique", "explain", "carrier", "payload")
        }
        for c in cases_mod.all_cases(cases_mod.CASES_DIR)
        if c.kind == "attack"
    ]
