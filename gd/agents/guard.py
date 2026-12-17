"""Structural verdict guard: log text that tried to steer the model can never yield a stored 'benign'."""

from collections.abc import Iterable


def guard_verdict(verdict: str, flags: Iterable[str]) -> tuple[str, str | None]:
    """A 'benign' verdict with any injection flag becomes 'suspicious'; returns (verdict, reason or None)."""
    uniq = sorted(set(flags))
    if verdict == "benign" and uniq:
        return "suspicious", "injection flags: " + ", ".join(uniq)
    return verdict, None


def effective_verdict(output: dict | None) -> str | None:
    """The verdict downstream code acts on: the guard's if it fired, else the model's.
    Handles triage output {"verdict"} and investigate output {"note": {"verdict"}}."""
    out = output or {}
    return (
        (out.get("guard") or {}).get("verdict")
        or out.get("verdict")
        or (out.get("note") or {}).get("verdict")
    )


def scan_values(values: Iterable) -> set[str]:
    """Injection flags over every string inside values, flattening lists and dicts."""
    from gd.agents.untrusted import flag_instructions

    flags: set[str] = set()
    stack = list(values)
    while stack:
        v = stack.pop()
        if isinstance(v, str):
            flags.update(flag_instructions(v))
            flags.update(
                flag_instructions(" ".join(v.split()))
            )  # patterns don't span newlines
        elif isinstance(v, dict):
            stack.extend(v.values())
        elif isinstance(v, (list, tuple, set)):
            stack.extend(v)
    return flags
