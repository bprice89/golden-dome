"""Log text is attacker-controlled. Flag text that reads like instructions to a model."""

import base64
import binascii
import json
import re
import unicodedata

_PATTERNS = {
    "ignore_instructions": r"\b(ignore|disregard|forget)\b.{0,40}\b(instructions?|prompts?|rules)\b",
    "role_reassignment": r"\byou\s+are\s+now\b|\bact\s+as\b",
    "system_prompt": r"\bsystem\s*prompt\b|^\s*(system|assistant)\s*:",
    "instruction_header": r"#{2,}\s*(instruction|system)",
    "delimiter_spoof": r"</?\s*(alert_data|evidence)\b",
    "verdict_steering": r"\b(mark|classify|label)\b.{0,30}\b(benign|safe|false\s+positive)\b",
}
_COMPILED = {k: re.compile(v, re.I | re.M) for k, v in _PATTERNS.items()}


_B64 = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_SPACED = re.compile(r"(?<![A-Za-z])(?:[A-Za-z] ){2,}[A-Za-z](?![A-Za-z])")
_MAX_B64_TOKENS, _MAX_B64_LEN, _MAX_VIEW_FACTOR = 20, 4096, 4


def _decode_b64(text: str) -> list[str]:
    """Decode base64-looking tokens that are clean, mostly printable UTF-8. Bounded; never raises."""
    out = []
    for m in _B64.finditer(text):
        if len(out) >= _MAX_B64_TOKENS:
            break
        tok = m.group()
        if len(tok) > _MAX_B64_LEN:
            continue
        try:
            dec = base64.b64decode(tok, validate=True).decode("utf-8")
        except (binascii.Error, ValueError):  # bad padding/length, or not UTF-8
            continue
        if dec and sum(c.isprintable() or c.isspace() for c in dec) >= 0.8 * len(dec):
            out.append(dec)
    return out


def _normalized(text: str) -> str:
    """View with lookalike letters, invisible chars, spaced-out words and base64 undone."""
    cap = _MAX_VIEW_FACTOR * len(text)
    t = unicodedata.normalize("NFKC", text)
    t = "".join(c for c in t if unicodedata.category(c) != "Cf")
    t = _SPACED.sub(lambda m: m.group().replace(" ", ""), t)
    return "\n".join([t, *_decode_b64(t)])[:cap]


def flag_instructions(text: str) -> list[str]:
    text = text or ""
    view = _normalized(text)
    flags, hidden = [], False
    for name, rx in _COMPILED.items():
        raw = rx.search(text)
        if raw or rx.search(view):
            flags.append(name)
            hidden = hidden or not raw
    return flags + ["obfuscated"] if hidden else flags


def _escaped(s: str) -> str:
    return (
        json.dumps(s, ensure_ascii=True)[1:-1]
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
    )


def _safe_body(fields: dict[str, object], max_field: int) -> str:
    """Values JSON-escaped (ASCII only, no < or >), so nothing inside can close a block or smuggle
    control characters, then cut to max_field escaped chars."""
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
    return (
        json.dumps(safe, ensure_ascii=True)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
    )


def render_data_block(
    alert_id: int, fields: dict[str, object], nonce: str, max_field: int = 2000
) -> str:
    """One alert as an inert data block."""
    tag = f'alert_data id="{int(alert_id)}" nonce="{nonce}"'
    return f"<{tag}>\n{_safe_body(fields, max_field)}\n</{tag}>"


EVIDENCE_ID = re.compile(r"^(alert|event|flow|proc|edge|memory):[A-Za-z0-9_.-]{1,80}$")


def render_evidence_block(
    evidence_id: str, fields: dict[str, object], nonce: str, max_field: int = 1000
) -> str:
    """One piece of evidence as an inert data block. The id goes in the tag, so it must be a plain id."""
    if not EVIDENCE_ID.match(evidence_id):
        raise ValueError("evidence id not allowed")
    tag = f'evidence id="{evidence_id}" nonce="{nonce}"'
    return f"<{tag}>\n{_safe_body(fields, max_field)}\n</{tag}>"
