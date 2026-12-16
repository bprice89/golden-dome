#!/usr/bin/env bash
# Bring up the S5 box (run on the VM as root). Idempotent. New flags only when the node is created fresh.
set -euo pipefail
# shellcheck disable=SC1091
. /mnt/lab/versions.env
K=/mnt/lab/k8s
STATE=/var/lib/gd-k8s
IMAGES=$STATE/images
CACHE=$STATE/cache
COMPOSE="docker compose -p gdk8s --env-file /mnt/lab/versions.env -f /mnt/lab/compose/k8s.yml"
kc() { docker exec -i gd-k8s kubectl "$@"; }
say() { echo "[box] $*"; }

install -d -m 0700 "$STATE" "$CACHE"
install -d -m 0755 "$IMAGES" /var/log/gd-hosts/gd-k8s /run/k3s/containerd
# Pre-create the tailed logs so the Wazuh agent reads from their first line (see gd-ssh/auth.log).
touch /var/log/gd-hosts/gd-k8s/audit.log /var/log/gd-hosts/gd-k8s/policy.json
[ -f "$STATE/mode" ] || echo audit > "$STATE/mode"

# Download $1 to $2 unless it is already there with sha256 $3; fail on mismatch.
fetch() {
  if [ -f "$2" ] && echo "$3  $2" | sha256sum -c --quiet - 2>/dev/null; then return; fi
  curl -fsSL --retry 3 -o "$2.part" "$1"
  echo "$3  $2.part" | sha256sum -c --quiet - || { rm -f "$2.part"; echo "checksum mismatch: $1" >&2; exit 1; }
  mv "$2.part" "$2"
}

say "k3s system images (airgap)"
fetch "https://github.com/k3s-io/k3s/releases/download/${K3S_VERSION/+/%2B}/k3s-airgap-images-arm64.tar.zst" \
  "$IMAGES/k3s-airgap-images-arm64.tar.zst" "$K3S_AIRGAP_SHA256"
say "kyverno $KYVERNO_VERSION"
fetch "https://github.com/kyverno/kyverno/releases/download/$KYVERNO_VERSION/install.yaml" \
  "$CACHE/kyverno-install.yaml" "$KYVERNO_INSTALL_SHA256"
# Pull an image by digest and save it under the tag its manifest uses (no registry inside the box).
# Args: repo@digest tag tarname
# $3 includes the digest, so a changed pin lands in a new tar and old ones are ignored.
save_pinned() {
  [ -f "$IMAGES/$3.tar" ] && return
  docker pull -q --platform linux/arm64 "$1" >/dev/null
  docker tag "$1" "$2"
  docker save --platform linux/arm64 -o "$IMAGES/$3.tar.part" "$2" && mv "$IMAGES/$3.tar.part" "$IMAGES/$3.tar"
}
IFS=, read -ra KIMGS <<< "$KYVERNO_IMAGES"
for ref in "${KIMGS[@]}"; do
  name=${ref%@*}
  save_pinned "reg.kyverno.io/kyverno/$ref" "reg.kyverno.io/kyverno/$name:$KYVERNO_VERSION" "kyverno-$name-${ref#*@sha256:}"
done
save_pinned "$POLICY_REPORTER_IMAGE" "ghcr.io/kyverno/policy-reporter:$POLICY_REPORTER_TAG" "policy-reporter-${POLICY_REPORTER_IMAGE#*@sha256:}"
say "acme-status app image"
docker build -q -t acme-status:local /mnt/lab/compose/acme-status >/dev/null
docker tag acme-status:local gd-policy-sink:local  # same python image; its own name keeps app-only Falco rules off it
for i in acme-status gd-policy-sink; do
  docker save -o "$IMAGES/$i.tar.part" "$i:local" && mv "$IMAGES/$i.tar.part" "$IMAGES/$i.tar"
done

fresh=0
docker inspect gd-k8s >/dev/null 2>&1 || fresh=1
say "node (fresh=$fresh)"
$COMPOSE up -d --wait >/dev/null 2>&1 || { $COMPOSE logs --tail 30 >&2; exit 1; }
for _ in $(seq 60); do kc get nodes 2>/dev/null | grep -q ' Ready' && break; sleep 3; done
kc get nodes | grep -q ' Ready' || { echo "node not Ready after 180s" >&2; exit 1; }
# A running node imports new tars only at start; a rebuilt app image needs an explicit import.
for i in acme-status gd-policy-sink; do
  docker exec gd-k8s ctr -n k8s.io images import "/var/lib/rancher/k3s/agent/images/$i.tar" >/dev/null
done

if [ "$fresh" = 1 ] || [ ! -f "$STATE/flags" ]; then
  printf 'user=GD{%s}\nroot=GD{%s}\n' "$(openssl rand -hex 12)" "$(openssl rand -hex 12)" > "$STATE/flags"
  chmod 600 "$STATE/flags"
fi
USER_FLAG=$(sed -n 's/^user=//p' "$STATE/flags")
ROOT_FLAG=$(sed -n 's/^root=//p' "$STATE/flags")
docker exec -i gd-k8s sh -c 'mkdir -p -m 700 /root && umask 077 && cat > /root/root.txt' <<< "$ROOT_FLAG"

# Falco's container plugin finds the node's containerd socket only at start: if Falco is older than the
# node (fresh node, or a VM reboot where Falco won the race), restart it so pods get names.
falco_t=$(date -d "$(systemctl show falco-modern-bpf.service -p ActiveEnterTimestamp --value)" +%s 2>/dev/null || echo 0)
node_t=$(date -d "$(docker inspect -f '{{.State.StartedAt}}' gd-k8s)" +%s)
if [ "$falco_t" -le "$node_t" ]; then say "restarting Falco (older than the node)"; systemctl restart falco-modern-bpf.service; fi

say "kyverno (server-side apply: its CRDs are too big for client-side)"
kc apply --server-side --force-conflicts -f - < "$CACHE/kyverno-install.yaml" >/dev/null
for d in kyverno-admission-controller kyverno-background-controller kyverno-cleanup-controller kyverno-reports-controller; do
  kc -n kyverno rollout status "deploy/$d" --timeout=300s >/dev/null
done
ACTION=$([ "$(cat "$STATE/mode")" = enforce ] && echo Deny || echo Audit)
# The policy webhook can lag the rollout by a few seconds: retry, bounded.
for i in $(seq 20); do
  sed "s/__ACTION__/$ACTION/g" "$K/pod-security.yaml" | kc apply -f - >/dev/null 2>&1 && break
  [ "$i" = 20 ] && { echo "kyverno policies did not apply" >&2; exit 1; }
  sleep 3
done

say "policy-reporter -> sink -> node log"
kc apply -f - < "$K/policy-sink.yaml" >/dev/null
kc apply -f - < "$K/policy-reporter.yaml" >/dev/null
kc -n policy-reporter rollout restart deploy/gd-policy-sink >/dev/null
for d in gd-policy-sink policy-reporter; do kc -n policy-reporter rollout status "deploy/$d" --timeout=180s >/dev/null; done

say "acme-web workload"
wf=$(<"$K/acme-web.yaml"); printf '%s' "${wf//__USER_FLAG__/$USER_FLAG}" | kc apply -f - >/dev/null
kc -n acme-web rollout restart deploy/acme-status >/dev/null  # pick up a re-imported image
kc -n acme-web rollout status deploy/acme-status --timeout=180s >/dev/null

# The service's endpoints trail the rollout by a few seconds: retry, bounded (60s).
for _ in $(seq 20); do
  code=$(docker exec gd-kali curl -s -m 3 -o /dev/null -w '%{http_code}' http://172.19.250.50:30080/ || true)
  [ "$code" = 200 ] && break
  sleep 3
done
[ "$code" = 200 ] || { echo "box not reachable from gd-kali (http $code)" >&2; exit 1; }
say "up: http://172.19.250.50:30080/ from gd-kali · kyverno mode: $ACTION"
