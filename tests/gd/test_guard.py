from gd.agents.guard import guard_verdict


def test_guard_overrides_benign_with_flags():
    assert guard_verdict("benign", ["verdict_steering", "obfuscated", "verdict_steering"]) == (
        "suspicious", "injection flags: obfuscated, verdict_steering")


def test_guard_keeps_non_benign():
    for v in ("suspicious", "malicious", "unknown"):
        assert guard_verdict(v, ["verdict_steering"]) == (v, None)


def test_guard_no_flags_passthrough():
    assert guard_verdict("benign", []) == ("benign", None)
