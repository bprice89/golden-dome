# mission/ - throwaway spike

Read-only "mission control" dashboard for the lab. Exploratory spike; it will be replaced by the real M5 build.

Run (VM + Wazuh up): `make mission`, then open http://127.0.0.1:8900

- `backend.py`: stdlib HTTP server, 127.0.0.1 only, GET-only. Reads Wazuh via `tests/lab/wazuh_client.py` creds (.env); the browser never sees them.
- Endpoints: `/api/scoreboard`, `/api/alerts`, `/api/timeline`, `/api/heatmap`, `/api/nodes`.
- ATT&CK: lit if `rule.mitre.id` is in alerts (24h) OR the S1 step's expected.yaml signature matches (the lab's custom/Falco/Zeek/auditd detections carry no mitre tags). Per-run markers are dropped from matching.
- Node state: `docker ps` in the VM; "recent alert" = alert in last 15m with that agent.name or Falco container.name. No containment state exists yet.
