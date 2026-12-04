"""Log text is attacker-controlled. Flag text that reads like instructions to a model."""
import re

_PATTERNS = {
    "ignore_instructions": r"\b(ignore|disregard|forget)\b.{0,40}\b(instructions?|prompts?|rules)\b",
    "role_reassignment": r"\byou\s+are\s+now\b|\bact\s+as\b",
    "system_prompt": r"\bsystem\s*prompt\b|^\s*(system|assistant)\s*:",
    "instruction_header": r"#{2,}\s*(instruction|system)",
    "delimiter_spoof": r"</?\s*alert_data\b",
    "verdict_steering": r"\b(mark|classify|label)\b.{0,30}\b(benign|safe|false\s+positive)\b",
}
_COMPILED = {k: re.compile(v, re.I | re.M) for k, v in _PATTERNS.items()}


def flag_instructions(text: str) -> list[str]:
    return [name for name, rx in _COMPILED.items() if rx.search(text or "")]
