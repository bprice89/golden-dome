#!/usr/bin/env bash
# Deploy Zeek, then exit non-zero as soon as any node is not running so systemd restarts us.
z=/opt/zeek/bin/zeekctl
$z deploy || { echo "zeekctl deploy failed" >&2; exit 1; }
# Zeek creates conn.log only on the first connection (it appends to an existing file). Create it now
# so the Wazuh agent, which waits for it, starts reading from offset 0 even on quiet bridges.
f="$(readlink -f /opt/zeek/logs/current)/conn.log"
[ -e "$f" ] || { (umask 022; : >>"$f"); chgrp zeek "$f"; }  # append: never replaces an open file
while sleep 30; do
  bad="$($z status 2>&1 | awk 'NR>1 && $4!="running"')"
  [ -z "$bad" ] || { echo "zeek nodes down: $bad" >&2; exit 1; }
done
