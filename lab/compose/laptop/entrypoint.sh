#!/bin/bash
# Runs osqueryd and the Wazuh agent (root); exits if either dies, so failure is visible.
set -u
# Pidfiles survive a container restart; stale ones make wazuh-control skip starting the agent.
rm -f /var/osquery/osqueryd.pid /var/ossec/var/run/*.pid
/opt/osquery/bin/osqueryd --flagfile=/etc/osquery/osquery.flags &
OSQ=$!
/var/ossec/bin/wazuh-control start >/dev/null
while kill -0 $OSQ 2>/dev/null && pgrep -x wazuh-agentd >/dev/null; do sleep 5; done
echo "osqueryd or wazuh-agentd exited" >&2
exit 1
