#!/usr/bin/env bash
# Bring up the S6 laptop box (run on the VM as root). Idempotent. Needs the lab and Wazuh up.
set -euo pipefail
STATE=/var/lib/gd-laptop
H=$STATE/home/alice
COMPOSE="docker compose -p gdlaptop --env-file /mnt/lab/versions.env -f /mnt/lab/compose/laptop.yml"
say() { echo "[laptop] $*"; }

docker inspect -f '{{.State.Running}}' gd-ssh 2>/dev/null | grep -qx true || { echo "gd-ssh not running: make lab-up first" >&2; exit 1; }
docker network inspect gd-wazuh >/dev/null 2>&1 || { echo "gd-wazuh network missing: make wazuh-up first" >&2; exit 1; }

# Alice's home: an SSH key that also opens gd-ssh, a stand-in browser password store, a Downloads dir.
install -d -m 0755 "$STATE/home"
install -d -m 0750 -o 2000 -g 2000 "$H" "$H/Downloads" "$H/.config" "$H/.config/google-chrome" "$H/.config/google-chrome/Default"
install -d -m 0700 -o 2000 -g 2000 "$H/.ssh"
[ -f "$H/.ssh/id_ed25519" ] || ssh-keygen -q -t ed25519 -N '' -C alice@gd-laptop -f "$H/.ssh/id_ed25519"
[ -f "$H/.ssh/id_ed25519.pub" ] || ssh-keygen -y -f "$H/.ssh/id_ed25519" > "$H/.ssh/id_ed25519.pub"
LD="$H/.config/google-chrome/Default/Login Data"
[ -f "$LD" ] || printf 'stand-in for Chrome saved passwords (no real credentials)\n' > "$LD"
chown 2000:2000 "$H/.ssh/id_ed25519" "$H/.ssh/id_ed25519.pub" "$LD"
chmod 600 "$H/.ssh/id_ed25519" "$LD"

# auditd watch on the key file (needs the file to exist first).
install -m 0640 /mnt/lab/sensors/auditd/gd-laptop.rules /etc/audit/rules.d/gd-laptop.rules
augenrules --load >/dev/null

# The agent's key is issued here, not by self-enrollment (the relay doesn't forward 1515). Mounted read-only
# as root:wazuh 0640, so alice can't read it.
$COMPOSE build -q >/dev/null
WAZUH_GID=$(docker run --rm --entrypoint getent gdlaptop-laptop group wazuh | cut -d: -f3)
MA="docker exec gd-wazuh-manager /var/ossec/bin/manage_agents"
agent_id() { $MA -l | sed -n 's/^ *ID: \([0-9]*\), Name: gd-laptop,.*/\1/p'; }
ID=$(agent_id)
[ -n "$ID" ] || { $MA -a any -n gd-laptop >/dev/null; ID=$(agent_id); }
[ -n "$ID" ] || { echo "could not register gd-laptop on the manager" >&2; exit 1; }
install -d -m 0750 "$STATE/agent"
KEYS=$STATE/agent/client.keys
NEW=$($MA -e "$ID" | tail -1 | base64 -d)
KEY_CHANGED=0
[ "$(cat "$KEYS" 2>/dev/null)" = "$NEW" ] || { printf '%s\n' "$NEW" > "$KEYS"; KEY_CHANGED=1; }
chown "0:$WAZUH_GID" "$KEYS"; chmod 0640 "$KEYS"

say "laptop + wazuh relay (waits for the laptop's agent to connect)"
$COMPOSE up -d --wait >/dev/null 2>&1 || { $COMPOSE logs --tail 30 >&2; exit 1; }
if [ "$KEY_CHANGED" = 1 ]; then docker restart gd-laptop >/dev/null; fi

# The pivot path, kept up across restarts by a watcher (see gd-laptop-hop.sh).
install -m 0755 /mnt/lab/laptop/gd-laptop-hop.sh /usr/local/sbin/gd-laptop-hop
cat > /etc/systemd/system/gd-laptop-hop.service <<'UNIT'
[Unit]
Description=S6 laptop -> gd-ssh:22 hop (re-applied when either container starts)
After=docker.service
Requires=docker.service
[Service]
ExecStart=/usr/local/sbin/gd-laptop-hop watch
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable gd-laptop-hop.service >/dev/null 2>&1
/usr/local/sbin/gd-laptop-hop apply
systemctl restart gd-laptop-hop.service
say "up"
