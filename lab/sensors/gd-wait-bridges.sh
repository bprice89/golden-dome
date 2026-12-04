#!/usr/bin/env bash
# Wait (bounded) for the lab bridges so sniffers don't start before the lab networks exist.
# Usage: gd-wait-bridges.sh [timeout_seconds]
t="${1:-120}"
for _ in $(seq 1 "$t"); do
  ok=1
  for b in gd-attacker gd-dmz gd-internal; do [ -d "/sys/class/net/$b" ] || ok=0; done
  [ "$ok" = 1 ] && exit 0
  sleep 1
done
echo "lab bridges not up after ${t}s" >&2
exit 1
