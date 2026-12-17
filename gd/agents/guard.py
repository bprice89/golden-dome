"""Structural verdict guard: log text that tried to steer the model can never yield a stored 'benign'."""
from collections.abc import Iterable


def guard_verdict(verdict: str, flags: Iterable[str]) -> tuple[str, str | None]:
    """A 'benign' verdict with any injection flag becomes 'suspicious'; returns (verdict, reason or None)."""
    uniq = sorted(set(flags))
    if verdict == "benign" and uniq:
        return "suspicious", "injection flags: " + ", ".join(uniq)
    return verdict, None
