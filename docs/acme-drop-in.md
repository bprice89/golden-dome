# Golden Dome at Acme — drop-in plan

How Golden Dome's AI triage/investigate/respond pipeline slots into a company ("Acme") that already runs a
security stack, without rebuilding the agents. Acme stands in for a real employer; this is a portfolio and
pitch artifact, not a deployment runbook.

## The one idea

The agents consume a single shape — the OCSF Detection Finding (`gd/ocsf.py`, class 2004). Every source
reaches them through a small **adapter** that maps its native alert to that `Finding`. Swapping a free lab
tool for Acme's paid product means writing (or pointing) one adapter, not touching triage, investigate,
respond, the store, or the board. The lab proves this: five adapters (`gd/connectors/adapters/`) map five
different native schemas to the same `Finding`, each checked against a recorded sample
(`tests/gd/test_slot_adapters.py`).

## The five slots

| Slot | Signal | Free lab source | Acme paid tool | Adapter |
|---|---|---|---|---|
| runtime | container/host syscalls | Falco (JSON) | Upwind | `adapters/runtime.py` |
| policy | admission / policy | Kyverno + policy-reporter | Kyverno + policy-reporter (same) | `adapters/policy.py` |
| endpoint | laptop / host EDR | osquery / Wazuh agent | SentinelOne | `adapters/endpoint.py` |
| cloud | cloud control-plane | AWS GuardDuty | AWS GuardDuty (same) | `adapters/cloud.py` |
| identity | auth / IdP | Keycloak | JumpCloud (or Keycloak) | `adapters/identity.py` |

policy and cloud map a tool Acme already runs, so the drop-in there is "point its native export at the
existing adapter". runtime and endpoint swap a free stand-in for a paid product — only that slot's adapter
changes.

## What each paid adapter needs

- **runtime → Upwind.** Upwind emits runtime detections over a webhook / API. Map its event (process,
  container, k8s pod, MITRE id) to `Finding` the way `runtime.py` maps Falco. Same fields, different names.
- **endpoint → SentinelOne.** Pull threats from the S1 management API (or its webhook). Map agent/endpoint
  id → `host`, the threat classification → `title`/`rule_uid`, S1 confidence → `severity_id`. The laptop is
  the asset, exactly as the osquery adapter treats `hostIdentifier`.
- **identity → JumpCloud.** JumpCloud directory-insights events (login, MFA, admin) map like the Keycloak
  adapter: event type → `rule_uid`, actor → `user`, source ip → `src_ip`.
- **cloud → GuardDuty, policy → Kyverno.** Same tools as the lab; reuse the adapters as-is, fed from Acme's
  real detector / policy-reporter instead of the lab's.

Each new adapter ships with a recorded real sample as a fixture and a test, the same contract the five lab
adapters already meet. No live credentials live in the repo.

## Alternative: Acme adopts Wazuh as the hub

If Acme would rather centralize first, point every source at Wazuh (Falco→Wazuh, S1/GuardDuty/JumpCloud via
their Wazuh integrations) and keep Golden Dome's single existing `WazuhConnector`. One connector instead of
five adapters. The cost: Acme must run and maintain Wazuh alongside tools it already pays for, and alerts
inherit Wazuh's rule shaping. The slot adapters are the lighter path when the paid tools are staying.

## Guardrails for a real pilot

- **Read-only first.** Enable triage and investigate only. Respond stays in "propose, human approves" — no
  automated containment (pod isolation, S1 quarantine, IdP session kill) without Security sign-off, per the
  same gate the lab's respond agent already enforces.
- **No secrets in the repo.** Adapters read from a secrets store (Vault / External Secrets), never checked-in
  keys. Golden Dome's public repo carries only sample fixtures, never real Acme data.
- **Scope the model.** The lab's local Ollama model is swapped for whatever LLM Acme approves; that's a
  policy decision, not a code one — the agents are model-agnostic behind their interface.
- **Verify before trusting a verdict.** Keep a human on anything the triage agent closes until its false-
  positive rate is measured on Acme's own alert volume.

## Status

The five lab adapters and their fixtures are built and tested (`gd/connectors/adapters/`,
`tests/gd/test_slot_adapters.py`). The paid-tool adapters above are specified, not built — each is a small
mapping function plus a recorded sample, following the lab adapters as the template.
