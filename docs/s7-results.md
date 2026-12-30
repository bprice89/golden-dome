# S7 results: Juice Shop web attacks vs. ET Open

First live run: `runs/S7/20261221T174254Z` (2026-12-21), scored with `gd score-live --scen S7`.
Detection is only the vendored ET Open web ruleset in Suricata (10,034 rules, none written for these attacks).
Idle soak beforehand: 30 min, 0 Suricata alerts, nothing disabled.

## Second run: with a WAF in front (2026-12-30)

Run `runs/S7/20261230T174728Z`, now baseline. Added: `gd-waf` (OWASP ModSecurity + Core Rule Set 4.32,
detect-only) in front of Juice Shop, and a Falco rule for any container connecting to `169.254.169.254`
(design: `docs/superpowers/specs/2026-12-30-waf-design.md`). Generic rulesets only; nothing written for S7.

| Step | First run (ET only) | With WAF | Newly caught by (CRS rule seen firing on this request in testing) |
|---|---|---|---|
| recon | yes | yes | |
| sqli_login | no | **yes** | WAF: 942100 SQL injection via libinjection (in the JSON body) |
| sqli_dump | yes | yes | |
| jwt_none | no | **no** | nothing: no CRS rule for `alg: none`; needs token validation at a gateway or the app |
| nosql_tamper | no | **yes** | WAF: 942290 MongoDB injection |
| ssrf | no | **yes** | WAF: 934110 SSRF; Falco: `gd-juice` (node) tried to connect to 169.254.169.254 |
| xxe_read | yes | yes | |

**6 of 7 caught.** Triage: suspicious and malicious. Containment is now possible: WAF alerts come from
gd-juice's log, so they name the machine, and the respond agent proposed `isolate_container gd-juice` (614 s,
past score-live's 10-minute wait; run marked timed out, every case triaged). The finding below is superseded
for web attacks behind the WAF; it still holds for anything only the network sensors see.

## First run: ET Open only (2026-12-21)

## Caught or missed

| Step | Attack | Caught? | ET rule that fired | Time to detect |
|---|---|---|---|---|
| recon | nmap `-sV` + http-enum | yes, by `-sV`'s version probes (no rule saw http-enum's path probing) | 2018317 ET SCAN NMAP SIP Version Detect, 2023753 MS Terminal Server on non-standard port | 14 s |
| sqli_login | `admin@juice-sh.op'--` in a JSON login body | **no** | none | - |
| sqli_dump | sqlmap union dump of Users | yes | 2008538 ET SCAN Sqlmap, 2006446 UNION SELECT in URI, 2053467 SELECT CAST in URI (28x), and 5 more | 2 s |
| jwt_none | unsigned `alg: none` token | **no** | none | - |
| nosql_tamper | `{"$ne": -1}` in a JSON PATCH body | **no** | none | - |
| ssrf | profile image URL → `169.254.169.254` metadata | **no** | none | - |
| xxe_read | XML upload with `SYSTEM "file:///etc/passwd"` | yes | 2018056 ET WEB_SERVER Possible XXE SYSTEM ENTITY in POST BODY | 1 s |

**3 of 7 caught.** Triage called the one S7 case (#151, 41 alerts) suspicious. The agents ran past score-live's
10-minute wait on that case (the run is marked timed out; triage, investigate and respond did all finish).
A timed-out run still goes into the score-live baseline once every case has an ok triage.

## Why the misses are missed

- **Attacks hidden in JSON bodies** (sqli_login, nosql_tamper): ET's SQL injection rules mostly look at the URI.
  A SQL injection in the URL (sqli_dump, via sqlmap) fired eight rules, one of them on sqlmap's user agent; the
  hand-written one in a JSON body (sqli_login) fired none.
- **Logic bugs that look like normal API calls** (jwt_none): a forged token is a valid-looking `Authorization`
  header. No network signature can tell it from a real one; only the app (or its logs) can.
- **SSRF**: the request to Juice Shop is an ordinary form post. The dangerous request is the one Juice Shop then
  makes to `169.254.169.254`, and in this lab that address goes nowhere, so there is no outbound traffic to see.
- What ET does catch is **noisy tools** (nmap, sqlmap) and **payloads with a famous shape** (UNION SELECT,
  `<!ENTITY ... SYSTEM`). A careful attacker using plain curl avoids most of it.

## Finding (first run): network-only detections can't be contained by the agents

Suricata alerts carry IP addresses, never a container or host name. The policy gate only lets an agent act on a
machine named in the case's structured alert fields. On case #151 the respond agent proposed `block_ip` twice and
`isolate_container gd-dvwa`; all were `rejected_by_policy`:

- `block_ip` with the IP in `target` (`'172.19.0.5' is not a lab container`). The agent put the address where the
  container name goes (related to the queued "respond block_ip target null" fix).
- `isolate_container gd-dvwa`: the wrong machine (Juice Shop was attacked, not DVWA), and not grounded in the
  case's alerts.

The gate did its job: nothing wrong was offered for approval. But it also means no right action can be offered
for a web attack seen only on the network. Closing that gap needs mapping lab IPs to machine names from the
lab's own address list (not in scope for S7: the design keeps the gate as is).

## Side effects seen

Falco on gd-kali also fired during recon (`gd_shell_in_container`, `Packet socket created in container`), opening
cases #149 and #150 with gd-kali as the asset. That is the attacker box's own sensor seeing nmap, a lab artifact.
On #150 the agent proposed isolating gd-kali, which passed the gate because Falco names the container.
score-live now closes such side cases (opened during the run, outside its steps) and lists them as `side_cases`.
