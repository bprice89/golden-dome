#!/usr/bin/env bash
# Deploy Zeek, then exit non-zero as soon as any node is not running so systemd restarts us.
z=/opt/zeek/bin/zeekctl
$z deploy || { echo "zeekctl deploy failed" >&2; exit 1; }
while sleep 30; do
  bad="$($z status 2>&1 | awk 'NR>1 && $4!="running"')"
  [ -z "$bad" ] || { echo "zeek nodes down: $bad" >&2; exit 1; }
done
