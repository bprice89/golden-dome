#!/usr/bin/env bash
# Generate the Wazuh TLS certs into /opt/gd/wazuh/certs (VM, root). Skips if present.
set -euo pipefail
. /mnt/lab/versions.env
OUT=/opt/gd/wazuh/certs
[ -s "$OUT/root-ca.pem" ] && exit 0
install -d -m 0755 "$OUT"
docker run --rm -v "$OUT:/certificates/" -v /mnt/lab/wazuh/config/certs.yml:/config/certs.yml:ro \
  -e CERT_TOOL_VERSION=4.14 -e CERT_TOOL_REPOSITORY=prod "$WAZUH_CERTS_IMAGE"
# Containers read keys as uid 1000 (indexer/dashboard) or root (manager).
chown -R 1000:1000 "$OUT"
chmod 0644 "$OUT"/*.pem
chmod 0400 "$OUT"/*-key.pem
