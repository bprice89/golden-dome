#!/usr/bin/env bash
# Provision the lab VM: Docker Engine (pinned) + auditd. Idempotent.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

# versions.env is on the read-only lab mount.
# shellcheck disable=SC1091
. /mnt/lab/versions.env

apt-get update -y
# Install only what's missing: auditd is apt-held later, and reinstalling a held package fails.
MISSING=""
for p in ca-certificates curl gnupg dnsutils auditd audispd-plugins; do
  dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q 'install ok installed' || MISSING="$MISSING $p"
done
[ -z "$MISSING" ] || apt-get install -y $MISSING

# Runtime state (certs, generated config, data) lives here, not in the ro mount.
install -d -m 0755 -o root -g root /opt/gd

install -d -m 0755 /etc/apt/keyrings
if [ ! -f /etc/apt/keyrings/docker.asc ]; then
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
fi
# Fail on a swapped key: the keyring must hold exactly the Docker release key.
DOCKER_KEY_FPR=9DC858229FC7DD38854AE2D88D81803C0EBFCD88
PRIMARY_FPRS="$(gpg --show-keys --with-colons /etc/apt/keyrings/docker.asc \
  | awk -F: '$1=="pub"{p=1} $1=="fpr"&&p{print $10; p=0}')"
if [ "$PRIMARY_FPRS" != "$DOCKER_KEY_FPR" ]; then
  rm -f /etc/apt/keyrings/docker.asc
  echo "Docker apt key mismatch or extra keys: ${PRIMARY_FPRS}" >&2
  exit 1
fi
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" \
  > /etc/apt/sources.list.d/docker.list
apt-get update -y
apt-get install -y \
  "docker-ce=${DOCKER_APT_VERSION}" "docker-ce-cli=${DOCKER_APT_VERSION}" \
  "containerd.io=${CONTAINERD_APT_VERSION}" \
  "docker-buildx-plugin=${BUILDX_APT_VERSION}" \
  "docker-compose-plugin=${COMPOSE_APT_VERSION}"
apt-mark hold docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin

# Sysbox: runs the S5 k3s node container user-namespaced, so a breakout stays in the node, not the VM.
# Pinned .deb from the GitHub release, verified against the checksum in versions.env. The VM has internet
# during provisioning (Docker is pulled the same way); the lab containers remain egress-less.
if [ "$(dpkg-query -W -f='${Version}' sysbox-ce 2>/dev/null)" != "${SYSBOX_VERSION}.linux" ]; then
  SYSBOX_DEB="/opt/gd/sysbox-ce_${SYSBOX_VERSION}.linux_arm64.deb"
  curl -fsSL -o "$SYSBOX_DEB" \
    "https://downloads.nestybox.com/sysbox/releases/v${SYSBOX_VERSION}/sysbox-ce_${SYSBOX_VERSION}.linux_arm64.deb" \
    || curl -fsSL -o "$SYSBOX_DEB" \
      "https://github.com/nestybox/sysbox/releases/download/v${SYSBOX_VERSION}/sysbox-ce_${SYSBOX_VERSION}.linux_arm64.deb"
  echo "${SYSBOX_DEB_SHA256}  ${SYSBOX_DEB}" | sha256sum -c -
  # The deb's postinst edits daemon.json and bounces docker; we rewrite daemon.json below to keep it authoritative.
  apt-get install -y "$SYSBOX_DEB"
  rm -f "$SYSBOX_DEB"
fi
systemctl enable --now sysbox

# Published ports default to loopback; the sysbox runtime lets the node container drop privileged.
# Restart docker only if the file changed.
# Pin docker0 away from the lab subnets (172.18-172.20). After a daemon restart docker0 can otherwise grab
# 172.20.0.0/16 and block the gd-dmz network.
DAEMON_JSON='{
  "ip": "127.0.0.1",
  "bip": "172.31.0.1/16",
  "runtimes": {
    "sysbox-runc": {
      "path": "/usr/bin/sysbox-runc"
    }
  }
}'
if [ "$(cat /etc/docker/daemon.json 2>/dev/null)" != "$DAEMON_JSON" ]; then
  install -d -m 0755 /etc/docker
  printf '%s\n' "$DAEMON_JSON" > /etc/docker/daemon.json
  systemctl restart docker
fi

systemctl enable --now docker auditd

# Lab containers can't reach the VM itself (lab/provision/gd-input-guard.sh). A unit, so it holds every boot.
install -m 0755 /mnt/lab/provision/gd-input-guard.sh /usr/local/sbin/gd-input-guard
cat > /etc/systemd/system/gd-input-guard.service <<'UNIT'
[Unit]
Description=Block lab containers from opening connections to the VM
Before=docker.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/gd-input-guard
[Install]
WantedBy=multi-user.target
UNIT
# Docker requires the guard: if it fails, no containers start unguarded.
install -d /etc/systemd/system/docker.service.d
printf '[Unit]\nRequires=gd-input-guard.service\nAfter=gd-input-guard.service\n' \
  > /etc/systemd/system/docker.service.d/gd-input-guard.conf
systemctl daemon-reload
systemctl enable gd-input-guard.service >/dev/null 2>&1
# Start once; on re-provision re-apply in place (a unit restart would also restart docker via Requires=).
if systemctl is-active --quiet gd-input-guard.service; then /usr/local/sbin/gd-input-guard
else systemctl start gd-input-guard.service; fi

# Wazuh indexer (OpenSearch) needs vm.max_map_count >= 262144. Raise only; never lower.
if [ "$(sysctl -n vm.max_map_count)" -lt 262144 ]; then
  echo 'vm.max_map_count=262144' > /etc/sysctl.d/99-gd-wazuh.conf
  sysctl --system >/dev/null
fi
