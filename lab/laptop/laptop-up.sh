#!/usr/bin/env bash
# Bring up the S6 laptop box (run on the VM as root). Idempotent; re-run after `make lab-up` recreates gd-ssh.
set -euo pipefail
STATE=/var/lib/gd-laptop
H=$STATE/home/alice
LOG=/var/log/gd-hosts/gd-laptop
LAPTOP_IP=172.21.250.10
COMPOSE="docker compose -p gdlaptop --env-file /mnt/lab/versions.env -f /mnt/lab/compose/laptop.yml"
say() { echo "[laptop] $*"; }

docker inspect -f '{{.State.Running}}' gd-ssh 2>/dev/null | grep -qx true || { echo "gd-ssh not running: make lab-up first" >&2; exit 1; }

# Alice's home: an SSH key that also opens gd-ssh, a stand-in browser password store, a Downloads dir.
install -d -m 0755 "$STATE/home" "$LOG"
touch "$LOG/osqueryd.results.log"  # pre-create so the Wazuh agent reads it from line 1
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

say "laptop container"
$COMPOSE up -d --build --wait >/dev/null 2>&1 || { $COMPOSE logs --tail 30 >&2; exit 1; }

# The stolen key's target: authorize alice's key for labuser on gd-ssh (idempotent).
docker exec -i gd-ssh sh -c 'k=$(cat); d=/home/labuser/.ssh; install -d -m 700 -o labuser -g labuser $d;
  touch $d/authorized_keys; grep -qxF "$k" $d/authorized_keys || echo "$k" >> $d/authorized_keys;
  chown labuser:labuser $d/authorized_keys; chmod 600 $d/authorized_keys' < "$H/.ssh/id_ed25519.pub"

# The one hop: laptop -> gd-ssh:22 only. Internal networks have no default route, so each side gets a /32
# route via its bridge gateway; DOCKER-USER runs before Docker's internal-network drops.
SSH_IP=$(docker inspect -f '{{(index .NetworkSettings.Networks "gd-internal").IPAddress}}' gd-ssh)
pid() { docker inspect -f '{{.State.Pid}}' "$1"; }
OLD=$(cat "$STATE/ssh_ip" 2>/dev/null || true)  # gd-ssh recreated with a new IP: drop the stale route
[ -n "$OLD" ] && [ "$OLD" != "$SSH_IP" ] && nsenter -t "$(pid gd-laptop)" -n ip route del "$OLD/32" 2>/dev/null || true
nsenter -t "$(pid gd-laptop)" -n ip route replace "$SSH_IP/32" via 172.21.0.1
nsenter -t "$(pid gd-ssh)" -n ip route replace "$LAPTOP_IP/32" via 172.18.0.1
iptables -N GD-LAPTOP 2>/dev/null || true
iptables -F GD-LAPTOP
iptables -A GD-LAPTOP -i gd-corp -o gd-internal -s "$LAPTOP_IP" -d "$SSH_IP" -p tcp --dport 22 -j ACCEPT
iptables -A GD-LAPTOP -i gd-internal -o gd-corp -s "$SSH_IP" -d "$LAPTOP_IP" -p tcp --sport 22 \
  -m conntrack --ctstate ESTABLISHED -j ACCEPT
# Appended, so containment blocks (the executor inserts DROPs at the top) always come first.
iptables -C DOCKER-USER -j GD-LAPTOP 2>/dev/null || iptables -A DOCKER-USER -j GD-LAPTOP
echo "$SSH_IP" > "$STATE/ssh_ip"
say "up: gd-laptop $LAPTOP_IP -> gd-ssh $SSH_IP:22"
