"""Input-slot adapters: each maps one tool's native alert to the OCSF Finding the agents consume.
A drop-in swaps a slot's source (free lab tool -> Acme paid tool) by registering a new adapter here;
the agents never change. See docs/superpowers/specs/2026-12-16-input-slots-design.md."""
from gd.connectors.adapters import cloud, endpoint, identity, policy, runtime
from gd.ocsf import Finding

# slot name -> native dict -> Finding (or None when the native event is not a finding, e.g. a policy pass).
ADAPTERS = {
    "runtime": runtime.to_finding,
    "policy": policy.to_finding,
    "endpoint": endpoint.to_finding,
    "cloud": cloud.to_finding,
    "identity": identity.to_finding,
}


def to_finding(slot: str, native: dict) -> Finding | None:
    if slot not in ADAPTERS:
        raise ValueError(f"unknown slot {slot!r}")
    return ADAPTERS[slot](native)
