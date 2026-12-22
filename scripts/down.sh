#!/usr/bin/env bash
# Stops what `make up` started: apps, store, lab VM, Ollama.
set -uo pipefail
cd "$(dirname "$0")/.."
for p in 'python -m gd\.orchestrator' 'python -m gd\.mission' 'python -m gd\.attack'; do pkill -f "$p" && echo "stopped: $p"; done
rm -f runs/apps/*.pid
docker stop gdcore-postgres-1 >/dev/null 2>&1 && echo "store stopped"
limactl stop gd-lab 2>/dev/null && echo "lab VM stopped"
# The Ollama app ignores a polite quit sometimes; end it by its process.
pkill -x Ollama && echo "Ollama stopped"; pkill -f 'Ollama.app/Contents/Resources/ollama' || true
