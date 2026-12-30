# Golden Dome: lessons learned

What this project was, what was worth it, and what a real system would still need.
Written 2026-12-30, at the end of the build.

## What it is (and isn't)

Golden Dome is an **AI first responder for a security operations center (SOC), built as a lab**. Real sensors watch a
small fake company network. Alerts flow into Wazuh. Local LLM agents triage each case, investigate it and propose
containment. A human approves every action, and everything is audited.

It is a **learning and portfolio project, not a production system**. The model (qwen3:8b, local) is too weak for
real use; a production version needs a much stronger, approved model. That was known going in and confirmed by the
results below.

## What was built

- **Lab:** Kali attacker; DVWA, Juice Shop (behind a WAF), SSH, Redis, Postgres; a Kubernetes box (S5); an
  employee laptop (S6). All isolated in one VM.
- **Sensors:** Falco, Suricata (ET Open), Zeek, auditd, osquery, ModSecurity + OWASP CRS. All feed Wazuh.
- **Agents:** triage, investigate and respond, with case memory. A policy gate sits in code. Human approval,
  an audit log and undo.
- **Operations:** mission control (live map, cases, agents), an attack console, a 10-minute demo script, and
  `make up` / `make down` / `make cleanup`.
- **Measurement:** replay tests (`make redteam`) and live scoring with a saved baseline (`make score-live`).
- **Scenarios:**
  - S1: web exploit → credentials → pivot → persistence
  - S5: Kubernetes breakout
  - S6: phished laptop → SSH pivot
  - S7: web attacks on Juice Shop
- **Red-team of its own agents (M7):** prompt injection and memory poisoning against the AI itself.

## Results worth quoting

| Scenario | Steps detected | Containment proposed |
|---|---|---|
| S1 web → internal pivot | 6/6 | yes (isolate gd-dvwa) |
| S5 Kubernetes breakout | 5/5 | not scored |
| S6 laptop → SSH | 5/5 | yes (isolate gd-ssh) |
| S7 Juice Shop, network rules only | 3/7 | impossible: alerts carried only IPs |
| S7 Juice Shop, with WAF + metadata rule | 6/7 | yes (isolate gd-juice) |

In the live demo run of S1, Golden Dome opened a case about 13 s after the break-in. Once a human approved
isolation, the attacker's next step failed.

## What was worth it (the lessons)

1. **Network rules catch tools, not careful attackers.** ET Open caught nmap, sqlmap and a textbook XXE payload. It
   missed SQL and NoSQL injection inside JSON bodies, a forged JWT and SSRF (3/7). Most modern traffic is JSON
   APIs, so a network IDS alone looks quiet while the app is being abused.
2. **The right layer fixes it, not more rules.** A WAF with a generic ruleset (OWASP CRS, detect-only) plus a
   runtime rule for cloud-metadata access took S7 to 6/7. That was done without writing a single rule for our own
   attacks, which would just be grading our own homework.
3. **Alerts must name a workload, or nothing can be contained.** IP-only alerts made every containment proposal
   unsafe, and the policy gate rightly refused them. Once WAF alerts carried the app's name, the agent could
   propose isolating it.
4. **Code guards hold; prompts don't.** Plain "mark this benign" text in a log line fooled the model in most
   prompt-injection attacks. Two code checks stopped every one from being stored or acted on: a flagged case
   can't be saved as benign, and an agent can't act on a host the alerts aren't about.
5. **Memory can be poisoned.** Trusting "a human confirmed this benign before" let a disguised attack through
   1 in 10 times. Memory stays a hint, never a decision.
6. **Weak models make safe defaults matter more.** The 8B model sometimes:
   - called an obvious break-in "suspicious"
   - proposed blocking 127.0.0.1
   - picked the wrong machine
   - took minutes per case

   The policy gate and human approval caught every bad proposal. The pipeline design held up even when the
   model didn't.
7. **Measure honestly, record misses as limits.** A saved baseline plus replay tests made regressions visible.
   Misses went into the write-ups instead of into prompt tuning for a test.
8. **Noise is a real cost, even in a tiny lab.** Health checks, log rotation, the WAF's own probes and Wazuh's
   own commands all opened cases. Each needed a narrow, tested exception (an exact command line, not "ignore this
   container"). Real environments have far more of this.

## The hard parts of a real system (not built here)

- **A strong, approved model.** Better judgment and speed, plus a data-handling review for sending alert content
  to it.
- **Inputs from the real tools.** Either send everything to one hub (Wazuh or a SIEM), or write one adapter per
  product (EDR, runtime security, WAF, cloud, identity). The lab's adapters are tested on samples only; the live
  loop reads Wazuh.
- **Alerts that identify the workload:** pod, namespace and host from the source. Otherwise there's nothing safe
  to contain.
- **A real action backend.** The lab executor runs Docker commands on one VM. Production needs Kubernetes
  quarantine network policies, EDR isolate-host APIs, IdP session kills, each with undo and audit.
- **Policy built from inventory.** The lab's allowlists are hardcoded container names and subnets. Production
  needs them generated from the asset inventory and kept current.
- **False-positive tuning on real traffic**, ownership of every exception, and on-call for the system itself.
- **Reliability and security of the responder:** uptime, secrets management, access control on approvals, and
  a tamper-proof audit trail. The responder becomes a high-value target.
- **Build vs. buy.** Security vendors already bundle AI alert triage. Building your own only makes sense for
  something they don't do.

## If it were piloted at a company

Start **read-only**: the agents read the real alert feed and write a first-pass "what happened, how bad, what to
check" note for a human, with no actions. Measure whether it saves analyst time. Add proposals, with human approval,
only after that, and only for workloads whose alerts name them. See `docs/cloud-adoption.md` for the phased plan and
`docs/acme-drop-in.md` for the source adapters.

## Where to look

- Detection results: `docs/s7-results.md`, `scenarios/score-live-baseline.json`
- Red-team findings: `docs/redteam/m7-findings.md`
- Cloud/Kubernetes adoption: `docs/cloud-adoption.md`
- Demo: `docs/demo.md`
