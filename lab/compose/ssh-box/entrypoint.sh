#!/bin/bash
# Runs sshd and rsyslog; exits if either dies so failure is visible.
set -u

# Pidfiles survive a docker restart; if the PID is reused, rsyslogd treats itself as already running.
rm -f /run/rsyslogd.pid
rsyslogd -n &
RSYSLOG=$!
for _ in $(seq 1 50); do [ -S /dev/log ] && break; sleep 0.1; done
/usr/sbin/sshd -D &
SSHD=$!

while kill -0 $SSHD 2>/dev/null && kill -0 $RSYSLOG 2>/dev/null; do
  sleep 5
done
echo "a supervised process exited" >&2
exit 1
