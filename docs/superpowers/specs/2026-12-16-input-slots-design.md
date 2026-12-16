# Input slots + Acme drop-in — design

## Intent / why

Golden Dome's agents already run off one common alert shape: the OCSF Detection Finding
(`gd/ocsf.py`, class 2004). Today only `wazuh_to_finding` produces it, so in the lab every sensor is
funnelled through Wazuh first. That hides the real portability claim: the agents don't care *which* tool
raised an alert, only that it arrives as a `Finding`.

Project 3 makes that claim concrete and gives the pitch its spine. We define **five input slots** by the
kind of signal they carry, write one small **adapter per slot** that maps that kind of tool's *native*
payload straight to a `Finding` (no Wazuh in the path), prove each with a **recorded real sample** as a
fixture, and write the **Acme drop-in plan** that maps each slot to the employer's paid tool — generic
name "Acme", El Toro never named in the public repo.

Depth chosen (with the user, 2026-12-16): **adapters + recorded fixtures**, not five live integrations and
not a paper-only plan. Best learning per effort; proves every shape in code without standing up and
babysitting five services.

## Goals

- Five slot adapters, each: `native dict -> Finding`, pure, no I/O.
- One recorded native sample per slot as a test fixture, mapped and asserted.
- The slots registered so a drop-in replaces the lab's free source with Acme's paid one by swapping the
  adapter, not touching the agents.
- The Acme drop-in plan doc: slot → free lab source → Acme paid tool, plus the "Acme adopts Wazuh as the
  hub" option as one documented alternative.

## Non-goals

- No live polling of five services (that's the "full live connectors" option we did not pick).
- No change to the agents, the grouping, or the store — they already consume `Finding`.
- No real El Toro data, API keys, or fixtures taken from `infosec-device-investigation`.

## Anti-goals

- A "common format" that quietly needs Wazuh-specific fields → the adapters must build a `Finding` from
  each tool's own payload, or the portability claim is false.
- Fixtures that are invented to fit the adapter (shape the adapter to real samples, not the reverse).

## The five slots

| Slot | Signal | Free lab source (native shape we record) | Acme paid tool (drop-in) |
|---|---|---|---|
| runtime | container/host syscalls | Falco JSON output (`-o json_output`) | Upwind |
| policy | admission / policy violations | policy-reporter webhook payload (our sink already gets it) | Kyverno + policy-reporter (same) |
| endpoint | laptop / host EDR | osquery scheduled-query result (or Wazuh-agent alert) | SentinelOne |
| cloud | cloud control-plane | an AWS GuardDuty finding (public schema) | GuardDuty (same) |
| identity | auth / IdP events | a Keycloak admin/login event | JumpCloud / Keycloak |

Two slots (policy, cloud, identity) use tools Acme already runs free or near-free; the drop-in there is
"point the existing tool's native export at the slot adapter". runtime and endpoint swap a free stand-in
(Falco, osquery) for a paid product (Upwind, SentinelOne) — the adapter changes, the agents do not.

## Approaches considered

- **A. Adapters + recorded fixtures (picked).** One pure mapper + one real sample per slot. Proves every
  shape, cheap, strong portfolio artifact (five real alert schemas side by side).
- **B. Full live connectors.** Five services polled live. Most realistic, most upkeep; the lab already
  funnels these through Wazuh, so the extra realism is small next to the cost.
- **C. Plan only.** The drop-in doc, no code. Cheapest, proves nothing.

## How it's built

- `gd/connectors/adapters/<slot>.py`: a `to_finding(native: dict) -> Finding` per slot, pure. Shared
  helpers (severity mapping, attack-id extraction) factored where they repeat, DRY.
- A slot registry `gd/connectors/adapters/__init__.py`: `{slot_name: to_finding}` so a drop-in wires a new
  source to a slot by name.
- Fixtures under `tests/fixtures/slots/<slot>.json`: a real native sample. runtime + policy are captured
  live from the lab; cloud + identity + endpoint use a representative public-schema sample (documented as
  such in the fixture's sidecar note).
- `tests/gd/test_slot_adapters.py`: for each slot, load the fixture, map it, assert the `Finding`'s key
  fields (uid, time, severity_id, title, attacks, host/container/user as applicable). TDD: the test and
  fixture come before the adapter.
- `docs/acme-drop-in.md`: the plan. Slot table above, what each adapter needs from the paid tool, the
  Wazuh-hub option as one alternative, and the "start read-only (triage/investigate), no auto-actions
  without Security sign-off" guardrail. Generic "Acme"; no El Toro name, keys, or data.

## Left to the builder

- Exact field paths in each native schema (read the real sample, map what's there).
- Which Wazuh-range or new rule/attack ids appear in samples — use what the sample carries.
- Whether endpoint's sample is osquery or a Wazuh-agent alert — pick whichever gives the cleaner native
  EDR shape when capturing.
