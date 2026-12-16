#!/usr/bin/env bash
# Remove the S5 box (run on the VM as root): node, its data volume and flags. Image tars stay for the next up.
set -euo pipefail
docker compose -p gdk8s --env-file /mnt/lab/versions.env -f /mnt/lab/compose/k8s.yml down -v >/dev/null
# Pod mounts under the socket dir outlive the node; unmount deepest first.
{ findmnt -rn -o TARGET | grep '^/run/k3s' || true; } | sort -r | xargs -r -n1 umount -l
rm -rf /run/k3s /var/lib/gd-k8s/flags
echo "[box] down"
