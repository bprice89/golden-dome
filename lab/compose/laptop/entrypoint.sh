#!/bin/bash
# Runs osqueryd (root) and exits if it dies, so failure is visible. The user's processes come from docker exec.
set -u
rm -f /var/osquery/osqueryd.pid
/opt/osquery/bin/osqueryd --flagfile=/etc/osquery/osquery.flags &
OSQ=$!
while kill -0 $OSQ 2>/dev/null; do sleep 5; done
echo "osqueryd exited" >&2
exit 1
