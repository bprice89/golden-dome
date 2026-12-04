"""Log text is attacker-controlled. Flag text that reads like instructions to a model."""
import json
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


def _escaped(s: str) -> str:
    return json.dumps(s, ensure_ascii=True)[1:-1].replace("<", "\\u003c").replace(">", "\\u003e")


def render_data_block(alert_id: int, fields: dict[str, object], nonce: str, max_field: int = 2000) -> str:
    """One alert as an inert data block. Values are JSON-escaped (ASCII only, no < or >), so nothing
    inside can close the block or smuggle control characters, then cut to max_field escaped chars."""
    safe = {}
    for k, v in fields.items():
        s = v if isinstance(v, str) else json.dumps(v, default=str)
        if len(_escaped(s)) > max_field:  # measure escaped: non-ASCII grows up to 12x
            n = size = 0
            while n < len(s) and size + len(_escaped(s[n])) <= max_field:
                size += len(_escaped(s[n]))
                n += 1
            s = s[:n] + f"…[truncated {len(s) - n} chars]"
        safe[k] = s
    body = json.dumps(safe, ensure_ascii=True).replace("<", "\\u003c").replace(">", "\\u003e")
    tag = f'alert_data id="{int(alert_id)}" nonce="{nonce}"'
    return f"<{tag}>\n{body}\n</{tag}>"
