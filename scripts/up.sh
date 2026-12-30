#!/usr/bin/env bash
# One command to bring Golden Dome back for the demo: model, store, VM, lab, apps, then the read-only preflight.
# Safe to rerun: every step skips or no-ops when its part is already up. Stop it all with `make down`.
set -euo pipefail
cd "$(dirname "$0")/.."
APPS=runs/apps; mkdir -p "$APPS"
say() { printf '\n== %s\n' "$*"; }
wait_for() { for _ in $(seq 1 60); do "$@" >/dev/null 2>&1 && return 0; sleep 2; done; "$@" >/dev/null 2>&1; }
ollama_up() { curl -fs -m 2 http://127.0.0.1:11434/api/tags; }

say "Ollama (4 answers at once)"
# The app reads OLLAMA_NUM_PARALLEL only at launch: restart it if it was running without the setting.
prev=$(launchctl getenv OLLAMA_NUM_PARALLEL || true)
launchctl setenv OLLAMA_NUM_PARALLEL 4   # lost on reboot
if [ "$prev" != 4 ] && ollama_up >/dev/null; then
  pkill -x Ollama || true; pkill -f 'Ollama.app/Contents/Resources/ollama' || true; sleep 2
fi
ollama_up >/dev/null || open -a Ollama
wait_for ollama_up || { echo "Ollama did not start" >&2; exit 1; }

# Docker Desktop and the store first, so a missing daemon fails in seconds, not after the lab is up.
say "Docker + store"
docker info >/dev/null 2>&1 || open -a Docker
wait_for docker info || { echo "Docker Desktop did not start" >&2; exit 1; }
make -s core-up

say "Lab VM";        make -s vm-up
say "Lab targets";   make -s lab-up
say "Wazuh";         make -s wazuh-up
say "Executor";      make -s executor-up
say "S5 box";        make -s box-up || echo "WARN: S5 box failed to start; S5 scenario unavailable (demo does not need it)"
say "S6 laptop";     make -s laptop-up

# Long-running apps in the background, logs in runs/apps/. Skipped if already running.
# set -m: each app gets its own process group, so a Ctrl-C here can't stop them.
set -m
start() {
  local name=$1 pattern=$2; shift 2
  if pgrep -f "$pattern" >/dev/null; then echo "$name already running"; return; fi
  nohup "$@" > "$APPS/$name.log" 2>&1 &
  echo $! > "$APPS/$name.pid"; echo "$name started (log: $APPS/$name.log)"
}
say "Apps"
start orchestrator 'python -m gd\.orchestrator' caffeinate -i uv run python -m gd.orchestrator
start mission 'python -m gd\.mission' uv run python -m gd.mission
start attack 'python -m gd\.attack' uv run python -m gd.attack
sleep 5

say "Preflight (read-only, warms the model)"
if uv run gd demo-check --warm; then
  echo; echo "Ready. Mission control: http://127.0.0.1:8900   Attack console: http://127.0.0.1:8901"
else
  echo; echo "Not ready: fix the FAIL lines above, then run make demo-prep"
fi
echo "Stop everything: make down"
