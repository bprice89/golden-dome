# WAF + metadata-egress detection (S7 follow-up)

## Why
S7 scored 3/7: Suricata's ET rules match attack shapes mostly in URLs, so attacks inside JSON bodies or
in normal-looking API calls passed. The user asked to add what real deployments use to see them.

## Approaches
- **A. ModSecurity + OWASP CRS in front of Juice Shop, detect-only (picked).** What companies put in front
  of web APIs; generic rules, nothing written for our script. Spike: catches the JSON SQLi (942100),
  NoSQL `$ne` (942290) and SSRF (934110); misses `alg:none` JWT; normal requests log nothing.
- B. Hand-written Suricata rules per miss: grading our own homework (rejected in the S7 design).
- C. Juice Shop's own logs: training-app feature, not real (rejected in the S7 design).

## Design
- `gd-waf` (owasp/modsecurity-crs 4.32.0 nginx, pinned by digest) on attacker + dmz, proxying to
  `gd-juice:3000`. Juice Shop moves to dmz only, so gd-kali can't bypass the WAF. A box already
  compromised on the dmz (gd-dvwa, gd-cve) still reaches Juice Shop directly, as an internal attacker would.
- `MODSEC_RULE_ENGINE=DetectionOnly`: attacks still reach the app, so S7 keeps measuring detection.
- Audit log (JSON lines) to `/var/log/gd-hosts/gd-juice/modsec_audit.json`, tailed by the VM agent. The
  directory names the asset, so WAF alerts carry `gd-juice` and containment becomes possible.
- Wazuh rule alerts when CRS's anomaly threshold is crossed (949110), the CRS "this is an attack" verdict.
- Falco: a connect attempt from any container to 169.254.169.254 (the upstream incubating rule ships
  disabled; lab networks have no egress, so the attempt is matched regardless of result).
- S7 attacks the WAF's address (the public face of Juice Shop); expected.yaml accepts WAF alerts as well
  as Suricata ones; `contain: [gd-juice, gd-kali]`.

## Non-goals
Blocking mode; JWT validation (needs an API gateway: documented as a remaining limit); rules tuned to S7.
