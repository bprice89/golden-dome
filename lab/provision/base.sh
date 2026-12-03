#!/usr/bin/env bash
# Provision the lab VM: Docker Engine (pinned) + auditd. Idempotent.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

# versions.env is on the read-only lab mount.
# shellcheck disable=SC1091
. /mnt/lab/versions.env

apt-get update -y
apt-get install -y ca-certificates curl gnupg auditd audispd-plugins

# Runtime state (certs, generated config, data) lives here, not in the ro mount.
install -d -m 0755 -o root -g root /opt/gd

install -d -m 0755 /etc/apt/keyrings
if [ ! -f /etc/apt/keyrings/docker.asc ]; then
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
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

systemctl enable --now docker auditd
