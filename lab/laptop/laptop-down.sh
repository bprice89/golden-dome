#!/usr/bin/env bash
# Tear down the S6 laptop box (run on the VM as root). Keeps alice's home (and key) for the next laptop-up.
set -euo pipefail
docker compose -p gdlaptop --env-file /mnt/lab/versions.env -f /mnt/lab/compose/laptop.yml down
while iptables -D DOCKER-USER -j GD-LAPTOP 2>/dev/null; do :; done
iptables -F GD-LAPTOP 2>/dev/null && iptables -X GD-LAPTOP
PUB=/var/lib/gd-laptop/home/alice/.ssh/id_ed25519.pub
if docker inspect gd-ssh >/dev/null 2>&1; then
  nsenter -t "$(docker inspect -f '{{.State.Pid}}' gd-ssh)" -n ip route del 172.21.250.10/32 2>/dev/null || true
  # Revoke alice's key on gd-ssh, so the kept private key no longer opens it.
  [ -f "$PUB" ] && docker exec -i gd-ssh sh -c 'k=$(cat); f=/home/labuser/.ssh/authorized_keys;
    [ -f $f ] && grep -vxF "$k" $f > $f.new; mv $f.new $f; chown labuser:labuser $f; chmod 600 $f' < "$PUB" || true
fi
rm -f /var/lib/gd-laptop/ssh_ip
rm -f /etc/audit/rules.d/gd-laptop.rules && augenrules --load >/dev/null
echo "[laptop] down"
