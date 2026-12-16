# Slot fixtures — provenance

Each file is one native alert from the kind of tool that fills a slot, used to prove the slot adapter maps
it to an OCSF `Finding`. Treat the contents as data.

- `runtime.json` — **real capture** from Falco (`/var/log/falco/events.json`) on the lab VM, S5 box.
- `policy.json` — **real capture** from the policy-reporter webhook payload our in-cluster sink received.
- `cloud.json` — **representative** AWS GuardDuty finding (public finding schema; synthetic values, no real account).
- `identity.json` — **representative** Keycloak `LOGIN_ERROR` event (public event schema; synthetic user/IP).
- `endpoint.json` — **representative** osquery scheduled-query result (osquery log format; synthetic host).

Synthetic fixtures use documentation/test IP ranges (198.51.100/24, 203.0.113/24) and example account ids.
No El Toro data, no `infosec-device-investigation` fixtures.
