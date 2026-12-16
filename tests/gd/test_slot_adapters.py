"""Each input slot maps its tool's native alert to the one OCSF Finding the agents consume.
Fixtures in tests/fixtures/slots are real captures (runtime, policy) or public-schema samples (cloud,
identity, endpoint); see that dir's SOURCES.md. TDD: these came before the adapters."""
import json
from pathlib import Path

import pytest

from gd.connectors.adapters import ADAPTERS, to_finding
from gd.ocsf import Finding

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "slots"


def _native(slot: str) -> dict:
    return json.loads((FIX / f"{slot}.json").read_text())


def test_every_slot_has_an_adapter():
    assert set(ADAPTERS) == {"runtime", "policy", "endpoint", "cloud", "identity"}


@pytest.mark.parametrize("slot", ["runtime", "policy", "endpoint", "cloud", "identity"])
def test_slot_maps_to_a_valid_finding(slot):
    f = to_finding(slot, _native(slot))
    assert isinstance(f, Finding)
    assert f.uid and f.title and f.rule_uid and f.observer  # required identity fields set
    assert 1 <= f.severity_id <= 5
    assert f.time is not None


def test_runtime_falco_privileged_pod():
    f = to_finding("runtime", _native("runtime"))
    assert f.observer == "falco"
    assert f.rule_uid == "gd_k8s_privileged_pod"
    assert f.attacks == ["T1610"]
    assert f.severity_id == 4  # Falco "Error"
    assert f.container == "c" and f.vpid == 1 and f.pid == 117452


def test_policy_reporter_fail_is_high():
    f = to_finding("policy", _native("policy"))
    assert f.observer == "KyvernoValidatingPolicy"
    assert f.rule_uid == "disallow-privileged-containers"
    assert f.severity_id == 4  # "high"
    assert "acme-web" in f.host and f.title == "Privileged containers are not allowed."


def test_policy_pass_is_skipped():
    native = _native("policy") | {"status": "pass"}
    assert to_finding("policy", native) is None  # only violations become findings


def test_cloud_guardduty_brute_force():
    f = to_finding("cloud", _native("cloud"))
    assert f.observer == "guardduty"
    assert f.rule_uid == "UnauthorizedAccess:EC2/SSHBruteForce"
    assert f.src_ip == "198.51.100.7"
    assert f.host == "i-99999999"
    assert f.severity_id == 3  # GuardDuty 5.0 -> Medium
    assert "T1110" in f.attacks


def test_identity_keycloak_login_error():
    f = to_finding("identity", _native("identity"))
    assert f.observer == "keycloak"
    assert f.rule_uid == "LOGIN_ERROR"
    assert f.src_ip == "203.0.113.42"
    assert f.user == "jsmith"


def test_endpoint_osquery_laptop():
    f = to_finding("endpoint", _native("endpoint"))
    assert f.observer == "osquery"
    assert f.host == "LT-ACME-0421"  # the laptop is the asset
    assert f.user == "jsmith"
    assert f.rule_uid == "pack/incident/suspicious_launchd"


# --- robustness: untrusted payloads, uid uniqueness (pr-reviewer findings) ---
from pydantic import ValidationError  # noqa: E402


def test_endpoint_uid_unique_per_row():
    # Two differential rows in one osquery run share host/name/unixTime but differ in columns.
    base = _native("endpoint")
    a = to_finding("endpoint", base)
    b = to_finding("endpoint", base | {"columns": dict(base["columns"], path="/tmp/other.plist")})
    assert a.uid != b.uid


def test_identity_uid_unique_per_ip():
    base = _native("identity")
    a = to_finding("identity", base)
    b = to_finding("identity", base | {"ipAddress": "203.0.113.99"})
    assert a.uid != b.uid


@pytest.mark.parametrize("slot,native", [
    ("cloud", {"id": "x", "updatedAt": "2026-12-16T00:00:00Z", "type": "Recon:EC2/Portscan", "severity": 2}),
    ("identity", {"realmId": "acme", "time": 1797441000000, "type": "LOGIN"}),
    ("endpoint", {"hostIdentifier": "h", "name": "q", "unixTime": 1797441030}),
])
def test_missing_optional_keys_do_not_crash(slot, native):
    f = to_finding(slot, native)
    assert isinstance(f, Finding) and 1 <= f.severity_id <= 5


@pytest.mark.parametrize("slot,native", [
    ("runtime", {"rule": "r", "priority": "warning", "output_fields": {}}),
    ("endpoint", {"hostIdentifier": "h", "name": "q", "columns": {}}),
    ("identity", {"realmId": "acme", "type": "LOGIN_ERROR"}),
])
def test_missing_timestamp_fails_loudly(slot, native):
    # A missing timestamp must raise (pipeline skips that one alert), never silently date it to 1970.
    with pytest.raises(ValidationError):
        to_finding(slot, native)
