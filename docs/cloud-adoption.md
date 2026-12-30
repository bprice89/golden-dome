# Golden Dome at a cloud-native company (M8)

What it would take to run Golden Dome's agents at "Acme": a mid-size company that runs everything on
Kubernetes, has plenty of telemetry, and thin security alerting. Analysis only; nothing here is deployed.
How individual alert sources plug in (one adapter per tool) is in `docs/acme-drop-in.md`; this doc covers the
rest: the Kubernetes-native mapping, what to check first, what the lab taught, and a phased pilot.

## 1. The mapping

| Area | Typical Acme setup | Golden Dome piece | Lab evidence |
|---|---|---|---|
| Runtime security | Commercial runtime sensor and/or Falco | runtime adapter (`adapters/runtime.py`) | Falco on every lab box, S1/S5 |
| Network flows | Cilium with Hubble | Hubble flow connector (new) | Zeek + Suricata stand in; S7 shows the limits |
| Process telemetry | Often missing | Tetragon, or the runtime sensor's process events | Falco syscalls, auditd |
| K8s audit logs | Often off on self-managed clusters | Enable; ship to the log pipeline; alert on secret reads, RBAC changes, exec | S5: API audit log → Wazuh rules 100200-05 |
| Policy | Kyverno or Gatekeeper | policy adapter (`adapters/policy.py`) | S5: Kyverno → policy-reporter |
| Logs / metrics | Kafka, Loki, Prometheus | stream detection layer writes an alert topic; Loki/Prometheus as read-only evidence tools | Wazuh rules + archives play this role |
| Secrets | Vault | Golden Dome's own secrets from Vault | `.env` in the lab |
| Alert routing | Slack, PagerDuty | notification sink for "needs a human" | mission control board |
| Containment | none, or manual `kubectl` | quarantine `CiliumNetworkPolicy` or scale to zero, after approval | executor: isolate / pause / block_ip / kill_process |

The agents themselves don't change. They read one shape (the OCSF Detection Finding) and propose actions
from a fixed list; a human approves each one.

## 2. Check these first (week one)

Each is a gap that makes everything downstream blind. Check, don't assume.

| Check | How | If missing |
|---|---|---|
| API audit logging on | API server flags `--audit-policy-file` / `--audit-log-path` (or the managed provider's audit setting) | Enable with a policy that records secrets, RBAC, exec and pod create at Metadata level |
| Runtime sensor alive and current | sensor DaemonSet ready on every node; image pinned by digest; rules updated this year | Reinstall pinned; an unmaintained Falco is worse than none (false confidence) |
| Process-level telemetry | does any source report process start + parent inside pods? | Tetragon, or turn on the runtime sensor's process events |
| Flow logs with pod identity | Hubble enabled and exporting | Enable Hubble export; needed for containment (section 3) |
| Policy reports collected | policy-reporter (or Gatekeeper audit) exporting violations | Install policy-reporter with a sink |
| Sensor images pinned | no `:latest` in sensor manifests | Pin by digest in the GitOps repo |

## 3. What the lab taught (and what it means at Acme)

**Network signatures catch tools, not careful attackers.** In S7 (`docs/s7-results.md`) the free ET Open
ruleset caught 3 of 7 web attacks: nmap, sqlmap and an XXE payload. It missed SQL and NoSQL injection inside
JSON bodies, a forged JWT, and SSRF. At Acme most traffic is JSON APIs, so a network IDS alone will look
quiet while the app is being abused. Needed: process telemetry inside pods (what the app *does* after the
request) and app or ingress logs as an alert source. Adding a WAF (OWASP Core Rule Set, detect-only) in front
of Juice Shop took it to 6 of 7; only the forged JWT still passes, which needs token validation at the gateway.

**Detections must name a workload, or nothing can be contained.** In S7 every alert carried only IP
addresses, so the policy gate refused every containment proposal: correct, but useless. In Kubernetes,
Hubble flows and Tetragon events carry pod and namespace names, which closes this gap natively. Prefer
sources that identify the workload over ones that only report addresses. In the lab, WAF alerts tagged with
the app's name made containment possible again (the agent proposed isolating gd-juice).

**The model is easy to steer; code must hold the line.** In M7 (`docs/redteam/m7-findings.md`) plain "mark
this benign" text inside a log line fooled triage in most attacks. Two code guards stopped every one:
a flagged case can't be stored as benign, and an agent can't propose containment against a machine the
case's alerts aren't about. At Acme, log fields are attacker-controlled (user agents, file names, pod
labels), so these guards are a requirement, not a nice-to-have.

**Memory helps and can be poisoned.** Trusting confirmed past cases recognized a benign backup every time
but let a disguised attack through 1 time in 10 (M7, S4). Keep memory as a hint; never let it close a case.

**A small local model is slow and imprecise.** On an M2 Max with qwen3:8b one case took about 83 s
(triage 7 s, investigate 60 s, respond 15 s), and a 41-alert case ran past a 10-minute wait (S7). The
respond agent also put an IP in the wrong field and named the wrong host. Acme would use a stronger approved
model, but the lesson stands: measure accuracy on Acme's own alerts before trusting any verdict.

**Attack tools trip the attacker's own sensors.** Falco on the Kali box flagged nmap (S7). At Acme, scanners
and pentests will do the same; give approved scanners an allow-list so they don't flood triage.

## 4. What adoption requires

- **Sign-off** from security and infrastructure leads before any connector reads production data.
- **A data review before any log goes to an external LLM.** Logs can hold personal data and secrets. Options:
  an approved hosted model under a data agreement, or a self-hosted model (the lab runs one; slower and
  weaker). The agents are model-agnostic, so this is a policy choice, not a rewrite.
- **A stream detection layer**, since alerting is thin: Sigma-style rules plus simple baselines over the
  Kafka/Loki stream, writing an alert topic the adapters read.
- **Containment limited to reversible actions with approval:** quarantine network policy, scale to zero,
  block an address. No automated action; the lab's "propose, human approves, audited, undoable" flow stays.
- **Deploy like any other service:** the company's CI/CD and GitOps, pinned images, secrets from Vault,
  read-only service accounts for the evidence tools.
- **A cost budget** for model calls per case, set from pilot measurements (not estimated here).

## 5. Phased pilot

| Phase | Scope | Exit criteria |
|---|---|---|
| 0. Check | Section 2 list on one non-production cluster | Audit logs, runtime sensor and flow export all confirmed working |
| 1. Triage only | Adapters + triage on that cluster; verdicts shown, nothing acted on | Analysts agree with verdicts on most cases over two weeks; false-benign rate measured |
| 2. Investigate | Add the investigate agent with read-only evidence tools (Loki, Prometheus, Hubble) | Timelines judged useful by the on-call analyst |
| 3. Propose | Respond agent proposes quarantine / scale-down; humans approve; every action audited and undoable | No wrong-workload proposal reaches the approval queue (policy gate) |
| 4. Expand | More clusters, more sources (endpoint, identity per the drop-in plan) | Cost per case inside budget |

Skipping straight to phase 3 is the failure mode to avoid: a steerable model with containment rights.

## 6. Status

Built and tested in the lab: the five source adapters, the guards, the policy gate, the approval flow,
replay and live scoring (`make score-live`), and scenarios S1, S5, S6, S7. Specified but not built: the
paid-tool adapters (drop-in plan), a Hubble connector, Tetragon, the stream detection layer, and a
Kubernetes quarantine executor.
