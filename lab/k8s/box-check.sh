#!/usr/bin/env bash
# Check a captured flag against this reset's flags (run on the VM as root). Flag on stdin, never in argv.
set -euo pipefail
read -r got
while IFS='=' read -r which want; do
  [ "$got" = "$want" ] && { echo "correct: $which flag"; exit 0; }
done < /var/lib/gd-k8s/flags
echo "not a flag for this reset"; exit 1
