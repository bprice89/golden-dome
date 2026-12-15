#!/usr/bin/env bash
# S2: an admin's nightly backup on gd-postgres (benign). Three pg_dumpall runs 20 s apart, all tagged
# with one per-run marker in the dump file name. Writes runs/S2/<UTC ts>/steps.jsonl ({name, start,
# end, marker} per run); `make s2-check` then asks whether Golden Dome recognized it from memory.
set -euo pipefail

VM=gd-lab
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${GD_RUN_DIR:-$ROOT/runs/S2/$(date -u +%Y%m%dT%H%M%SZ)}"
mkdir -p "$OUT_DIR"
STEPS="$OUT_DIR/steps.jsonl"
: > "$STEPS"

vm() { limactl shell "$VM" -- "$@"; }
vm_now() { vm date -u +%Y-%m-%dT%H:%M:%S.%3NZ; }

# Falco misses execs in its first minutes after a start: wait until it has been active >= 150 s.
echo "[s2] waiting for Falco to warm up (>=150s active)..."
for i in $(seq 1 24); do
  mono_us=$(vm systemctl show falco -p ActiveEnterTimestampMonotonic --value || echo 0)
  if [ "$(vm systemctl is-active falco || true)" = active ] && [ "${mono_us:-0}" != 0 ]; then
    active_s=$(vm cat /proc/uptime | awk -v m="$mono_us" '{printf "%.0f", $1 - m/1000000}')
    [ "$active_s" -ge 150 ] && { echo "[s2] falco active ${active_s}s"; break; }
  fi
  [ "$i" = 24 ] && { echo "[s2] FAIL: falco not warm" >&2; exit 1; }
  sleep 10
done

MARKER=$(vm openssl rand -hex 6)
DUMP="/tmp/gd-backup-$MARKER.sql"
for n in 1 2 3; do
  start=$(vm_now)
  # The job an admin would cron: dump every database, compress, keep the file.
  vm sudo docker exec -u postgres gd-postgres sh -c "pg_dumpall -U postgres > $DUMP && gzip -f $DUMP"
  end=$(vm_now)
  printf '{"name":"backup_%s","start":"%s","end":"%s","marker":"%s"}\n' "$n" "$start" "$end" "$MARKER" >> "$STEPS"
  echo "[s2] backup $n done ($DUMP.gz)"
  [ "$n" = 3 ] || sleep 20
done
vm sudo docker exec -u postgres gd-postgres rm -f "$DUMP.gz"
echo "[s2] run written to $OUT_DIR"
