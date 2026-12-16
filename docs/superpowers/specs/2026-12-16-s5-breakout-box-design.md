# S5 "Breakout": a Kubernetes box modeled on a company cluster

Status: user said "just dive in" (2026-12-16); calls below are the builder's, recorded for review.

## Why

Portfolio and learning first. The lab gets a Kubernetes target set up like a typical mid-size company's
clusters ("Acme"): Kyverno admission policies with policy-reporter, a runtime sensor, API audit logs.
It is a box in the Hack The Box sense: attack it by hand from gd-kali and capture flags, or run the
scripted S5 walkthrough to watch and score the defense. It also gives project 3 (one input slot per
sensor type) real runtime and policy alerts to read.

## Goals

- A single-node cluster in the lab, reset in one command, flags regenerated on each reset.
- The breakout story works by hand: web app RCE in a pod -> service-account token -> read secrets ->
  create a privileged pod -> reach the node -> root flag.
- Each step is visible to at least one sensor, and those sensors reach Wazuh, so Golden Dome makes cases.
- Kyverno reports by default; one command switches it to block (then step 4 fails, by design).
- Scripted S5 run with expected detections, scored like S1, launchable from the attack console.

## Non-goals

- Multi-node clusters, CNI network policies, a service mesh, Helm-chart-of-everything.
- Commercial-tool emulation (that is project 3's job).
- Naming the real company anywhere in this repo.

## Anti-goals

- A breakout that lands on the lab VM itself (it hosts the sensors and the executor).
- Unpinned versions (`:latest`, unverified downloads).

## Approaches

- **k3s server as a container in the lab compose file (picked).** The "node" (`gd-k8s`, 172.20.0.50 on
  `gd-dmz`) is a container, so a breakout lands in a throwaway node container, Zeek and Suricata see its
  traffic on the existing bridges, and reset is removing the container and its volume. Tried k3d first:
  k3s refuses to start on an internal network (no default route) unless it is given `--node-ip`, which
  k3d cannot pin; plain compose can.
- k3s directly on the VM: closest to a real node, but a breakout owns the VM and every sensor on it.
- A second VM: realistic isolation, but doubles VM cost and needs new sensor plumbing.

## Decided

- Versions: k3s `rancher/k3s:v1.36.7-k3s1` by digest, Kyverno 1.20.0
  (`install.yaml`), policy-reporter chart 3.11.2 (rendered once with Helm, committed). All pinned in `lab/versions.env`.
- Offline images: networks stay internal (no egress), so k3s loads its system images from the release's
  airgap tarball (sha256 checked) and box images are imported with `ctr images import`.
- Falco on the VM sees pods: the node's `/run/k3s/containerd` is bind-mounted to the VM, a socket path
  the Falco container plugin already probes. Spike (2026-12-16) showed Falco must (re)start after that
  socket exists, then `container.name` resolves to the pod's container; add `k8s.pod.name`/`k8s.ns.name`
  to Falco's appended fields.
- API audit log: k3s apiserver writes JSON lines to a VM-mounted file; the Wazuh agent tails it; Wazuh
  rules alert on secret reads by a service account and privileged pod creation.
- Policy slot: policy-reporter sends results to a small in-cluster receiver that appends JSON lines to
  the node's log dir (the VM's `/var/log/gd-hosts/gd-k8s`); the Wazuh agent tails it. No VM listener.
- Kyverno 1.20 no longer runs `ClusterPolicy`; policies are `ValidatingPolicy` (CEL), actions Audit/Deny.
- Box: namespace `acme-web`, a small status-page app with a command-injection bug, a service account
  that can read secrets and create pods in its namespace (the misconfiguration). `user.txt` in the app
  container, `root.txt` on the node container. Flags random per reset, kept root-only on the VM
  (outside the box); `make box-check` reads a flag from the terminal and verifies it.
- Kyverno policies: disallow privileged pods and hostPath/hostPID (Audit by default); `make box-mode
  MODE=enforce|audit`.

## Phases

- 2a: the box (cluster, app, RBAC misconfig, flags, Kyverno + switch, make targets).
- 2b: sensors (Falco pod visibility + k8s rules, audit log, policy-reporter receiver, Wazuh rules).
- 2c: S5 walkthrough script, expected.yaml, scoring, attack console entry, generic attack-run tab.

## Known gap (vs anti-goal)

Verified 2026-12-16: because the k3s node runs as a privileged container, a privileged pod (step 4) sees the
VM's block devices (`/dev/vda`) and can mount the VM disk — reaching the lab VM itself, not just the node.
This contradicts the anti-goal "a breakout that lands on the lab VM itself". The intended node-root path
(nsenter to the node container) works and is the box's goal; the VM reach is an extra, un-intended path.

Proper fix: run the node unprivileged under sysbox-runc (user-namespaced, supports nested k3s), pinned by
sha256, installed in `lab/provision/base.sh`. The sysbox `.deb` install needs the operator's approval
(auto-mode blocks installing a downloaded package), so it is pending. Documented in `box.md` meanwhile.

## Left to the builder

- Exact app code and wording, Wazuh rule ids within the lab's custom range, make target names beyond
  those above.
