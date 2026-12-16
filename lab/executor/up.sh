#!/usr/bin/env bash
# Runs in the VM as root: `make executor-up` pipes the repo .env on stdin. Installs the signing key, starts the executor.
set -euo pipefail
D=/opt/gd/executor
umask 077
install -d -m 0700 "$D" "$D/state"
key="$(grep '^GD_EXECUTOR_KEY=' | head -1 | cut -d= -f2- || true)"
[ "${#key}" -ge 32 ] || { echo "GD_EXECUTOR_KEY missing in .env or shorter than 32 chars" >&2; exit 1; }
printf '%s' "$key" > "$D/key.new" && mv "$D/key.new" "$D/key"
docker compose -p gdexec --env-file /mnt/lab/versions.env -f /mnt/lab/executor/docker-compose.yml up -d --build
