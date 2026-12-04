#!/bin/bash
# Runs sshd, rsyslog and the Wazuh agent; exits if any dies so failure is visible.
# Enrolls with a retry loop because the manager may start after this container.
set -u
: "${WAZUH_MANAGER:?}" "${WAZUH_AGENT_NAME:?}"
OSSEC=/var/ossec

sed -i "s|<address>[^<]*</address>|<address>${WAZUH_MANAGER}</address>|" "$OSSEC/etc/ossec.conf"
# sshd logs to syslog (auth.log); the agent tails that file.
grep -q '/var/log/auth.log' "$OSSEC/etc/ossec.conf" || sed -i 's|</ossec_config>|  <localfile>\n    <log_format>syslog</log_format>\n    <location>/var/log/auth.log</location>\n  </localfile>\n</ossec_config>|' "$OSSEC/etc/ossec.conf"

# Pidfiles survive a docker restart; if their PID is reused, rsyslogd and wazuh-control treat the
# daemon as already running. Nothing else runs yet, so they are all stale.
rm -f /run/rsyslogd.pid "$OSSEC"/var/run/*.pid
rsyslogd -n &
RSYSLOG=$!
for _ in $(seq 1 50); do [ -S /dev/log ] && break; sleep 0.1; done
/usr/sbin/sshd -D &
SSHD=$!

# Enroll only without a key. A fresh container gets a new key (manager replaces the old entry);
# a restarted one keeps client.keys, and re-enrolling with that same key is refused as a duplicate.
until awk -v n="$WAZUH_AGENT_NAME" '$2 == n {f=1} END {exit !f}' "$OSSEC/etc/client.keys" 2>/dev/null \
    || "$OSSEC/bin/agent-auth" -m "$WAZUH_MANAGER" -A "$WAZUH_AGENT_NAME"; do
  kill -0 $SSHD 2>/dev/null || exit 1
  echo "enrollment failed, retrying in 5s" >&2; sleep 5
done
"$OSSEC/bin/wazuh-control" start

while kill -0 $SSHD 2>/dev/null && kill -0 $RSYSLOG 2>/dev/null && pgrep -x wazuh-agentd >/dev/null; do
  sleep 5
done
echo "a supervised process exited" >&2
exit 1
