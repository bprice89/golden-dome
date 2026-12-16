#!/usr/bin/env bash
# Switch Kyverno pod-security policies between audit (report only) and enforce (block). Run on the VM as root.
set -euo pipefail
case "${1:-}" in audit|enforce) ;; *) echo "usage: box-mode.sh audit|enforce" >&2; exit 2 ;; esac
echo "$1" > /var/lib/gd-k8s/mode
ACTION=$([ "$1" = enforce ] && echo Deny || echo Audit)
sed "s/__ACTION__/$ACTION/g" /mnt/lab/k8s/pod-security.yaml | docker exec -i gd-k8s kubectl apply -f - >/dev/null
echo "[box] kyverno mode: $ACTION"
