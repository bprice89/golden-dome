#!/usr/bin/env bash
# The S6 pivot path, laptop -> gd-ssh:22 only. `apply` sets it once; `watch` (the systemd unit) re-applies it
# when a container starts or joins a network: restarts and reconnects drop routes, a new gd-ssh loses the key.
set -euo pipefail
STATE=/var/lib/gd-laptop
LAPTOP_IP=172.21.250.10
PUB=$STATE/home/alice/.ssh/id_ed25519.pub

running() { [ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" = true ]; }
pid() { docker inspect -f '{{.State.Pid}}' "$1"; }

apply() {
  running gd-ssh && running gd-laptop || { echo "[hop] waiting: gd-ssh and gd-laptop must both run"; return 0; }
  # alice's key opens labuser on gd-ssh. Read-only check first: this runs on every container start, and the
  # write (a shell plus authorized_keys) is what Falco flags, so only do it when the key is missing.
  local key; key=$(cat "$PUB")  # outside the ||: a missing .pub stops apply
  docker exec gd-ssh grep -qxF "$key" /home/labuser/.ssh/authorized_keys 2>/dev/null ||
  docker exec -i gd-ssh sh -c 'k=$(cat); d=/home/labuser/.ssh; install -d -m 700 -o labuser -g labuser $d;
    touch $d/authorized_keys; grep -qxF "$k" $d/authorized_keys || echo "$k" >> $d/authorized_keys;
    chown labuser:labuser $d/authorized_keys; chmod 600 $d/authorized_keys' < "$PUB"
  local ssh_ip old
  ssh_ip=$(docker inspect -f '{{(index .NetworkSettings.Networks "gd-internal").IPAddress}}' gd-ssh)
  [ -n "$ssh_ip" ] || { echo "[hop] gd-ssh has no gd-internal IP" >&2; return 1; }
  old=$(cat "$STATE/ssh_ip" 2>/dev/null || true)  # gd-ssh recreated with a new IP: drop the stale route
  if [ -n "$old" ] && [ "$old" != "$ssh_ip" ]; then nsenter -t "$(pid gd-laptop)" -n ip route del "$old/32" 2>/dev/null || true; fi
  # Internal networks have no default route, so each side gets a /32 via its bridge gateway.
  nsenter -t "$(pid gd-laptop)" -n ip route replace "$ssh_ip/32" via 172.21.0.1
  nsenter -t "$(pid gd-ssh)" -n ip route replace "$LAPTOP_IP/32" via 172.18.0.1
  iptables -N GD-LAPTOP 2>/dev/null || true
  iptables -F GD-LAPTOP
  iptables -A GD-LAPTOP -i gd-corp -o gd-internal -s "$LAPTOP_IP" -d "$ssh_ip" -p tcp --dport 22 -j ACCEPT
  iptables -A GD-LAPTOP -i gd-internal -o gd-corp -s "$ssh_ip" -d "$LAPTOP_IP" -p tcp --sport 22 \
    -m conntrack --ctstate ESTABLISHED -j ACCEPT
  # Appended, so containment blocks (the executor inserts DROPs at the top) always come first.
  iptables -C DOCKER-USER -j GD-LAPTOP 2>/dev/null || iptables -A DOCKER-USER -j GD-LAPTOP
  echo "$ssh_ip" > "$STATE/ssh_ip"
  echo "[hop] gd-laptop $LAPTOP_IP -> gd-ssh $ssh_ip:22"
}

case "${1:-}" in
  apply) apply ;;
  watch)
    # Listen from before the first apply, so a start between the two isn't missed. Each apply runs in its
    # own process: inside `f || ...` bash ignores set -e, which would let a half-applied hop pass.
    since=$(date +%s)
    "$0" apply || echo "[hop] apply failed; will retry on next start" >&2
    # Network connects (e.g. undoing an isolate) carry a container id, not a name, so any start/connect
    # re-applies; apply is idempotent and cheap.
    docker events --since "$since" --filter type=container --filter type=network \
      --filter event=start --filter event=connect --format '{{.Type}}' |
    while read -r _; do "$0" apply || echo "[hop] apply failed; will retry on next start" >&2; done
    exit 1 ;;  # docker events ended (daemon restart): systemd restarts the watcher
  *) echo "usage: $0 apply|watch" >&2; exit 2 ;;
esac
