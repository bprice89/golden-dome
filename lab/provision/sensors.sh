#!/usr/bin/env bash
# Install and configure VM sensors (Falco, Suricata, Zeek, auditd rules, Wazuh agent). Idempotent.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
# shellcheck disable=SC1091
. /mnt/lab/versions.env
S=/mnt/lab/sensors

# Add an apt repo whose key must be exactly the pinned fingerprint (same check as base.sh).
add_repo() { # name key_url fingerprint sources_line
  local name=$1 url=$2 fpr=$3 line=$4 key=/etc/apt/keyrings/$1.asc
  install -d -m 0755 /etc/apt/keyrings
  [ -f "$key" ] || curl -fsSL --retry 3 "$url" -o "$key"
  local got
  got="$(gpg --show-keys --with-colons "$key" | awk -F: '$1=="pub"{p=1} $1=="fpr"&&p{print $10; p=0}')"
  if [ "$got" != "$fpr" ]; then
    rm -f "$key"
    echo "$name apt key mismatch or extra keys: ${got}" >&2
    exit 1
  fi
  echo "deb [arch=$(dpkg --print-architecture) signed-by=$key] $line" > "/etc/apt/sources.list.d/$name.list"
}
CODENAME_VER="$(. /etc/os-release && echo "$VERSION_ID")"
# Falco: key identical to the copy in github.com/falcosecurity/falco-website (static/repo/falcosecurity-packages.asc); no fingerprint is published in the docs.
add_repo falco https://falco.org/repo/falcosecurity-packages.asc \
  478B2FBBC75F4237B731DA4365106822B35B1B1F "https://download.falco.org/packages/deb stable main"
# Wazuh: fingerprint as published in the Wazuh docs.
add_repo wazuh https://packages.wazuh.com/key/GPG-KEY-WAZUH \
  0DCFCA5547B19D2A6099506096B3EE5F29111145 "https://packages.wazuh.com/4.x/apt/ stable main"
# Zeek: matches https://build.opensuse.org/projects/security:zeek/signing_keys (OBS project page).
add_repo zeek "https://download.opensuse.org/repositories/security:/zeek/xUbuntu_${CODENAME_VER}/Release.key" \
  F9FA0223B56B116C363737EF5DA57BDD6DD785CA "https://download.opensuse.org/repositories/security:/zeek/xUbuntu_${CODENAME_VER}/ /"
apt-get update -y

# Wazuh agent: the manager address and name are set at install time so it enrolls on first start.
WAZUH_MANAGER=127.0.0.1 WAZUH_AGENT_NAME=gd-lab-vm \
  apt-get install -y "wazuh-agent=${WAZUH_AGENT_APT_VERSION}"
apt-get install -y --no-install-recommends "falco=${FALCO_APT_VERSION}" \
  "suricata=${SURICATA_APT_VERSION}" "zeek=${ZEEK_APT_VERSION}"
apt-mark hold wazuh-agent falco suricata zeek auditd audispd-plugins  # upgrades would rewrite watched binaries

# Copy a config into place; set CHANGED=1 when the content differs. Args: src dst [mode].
CHANGED=0
put() {
  install -d "$(dirname "$2")"
  if ! cmp -s "$1" "$2"; then install -m "${3:-0644}" "$1" "$2"; CHANGED=1; fi
}

# Bridges must exist before sniffers start; docker.service recreates them at boot.
install -m 0755 "$S/gd-wait-bridges.sh" /usr/local/sbin/gd-wait-bridges
dropin() { # unit extra-lines...
  install -d "/etc/systemd/system/$1.service.d"
  printf '%s\n' "[Unit]" "After=docker.service" "Wants=docker.service" "[Service]" "${@:2}" \
    > "/etc/systemd/system/$1.service.d/gd.conf"
}
dropin suricata "ExecStartPre=/usr/local/sbin/gd-wait-bridges 120" "TimeoutStartSec=180" "Restart=on-failure" "RestartSec=15"
# Logcollector re-checks a missing file only every ~64s, then starts at its end, so start the
# agent after Zeek has created conn.log (bounded; the agent still starts if Zeek never does).
dropin wazuh-agent "ExecStartPre=-/bin/sh -c 'for i in \$\$(seq 80); do [ -e /opt/zeek/logs/current/conn.log ] && exit 0; sleep 1; done'" "TimeoutStartSec=150"
# Falco must come up after docker so its container plugin can reach docker.sock.
dropin falco-modern-bpf

# Falco: modern eBPF, JSON to /var/log/falco/events.json. falcoctl would auto-update rules, so mask it.
install -d -m 0755 /var/log/falco
put "$S/falco/falco.yaml" /etc/falco/falco.yaml
put "$S/falco/gd_rules.yaml" /etc/falco/rules.d/gd_rules.yaml
systemctl mask falcoctl-artifact-follow.service
systemctl daemon-reload
systemctl enable falco-modern-bpf.service
if [ "$CHANGED" = 1 ] || ! systemctl is-active --quiet falco-modern-bpf.service; then systemctl restart falco-modern-bpf.service; fi

# Suricata: local rules + vendored ET Open web subset (no suricata-update), af-packet on the lab bridges.
CHANGED=0
put "$S/suricata/suricata.yaml" /etc/suricata/suricata.yaml
put "$S/suricata/local.rules" /etc/suricata/rules/local.rules
ET_TMP=$(mktemp -d)
python3 "$S/suricata/apply-disable.py" "$S/suricata/et" "$S/suricata/disable.txt" "$ET_TMP"
for f in "$ET_TMP"/*.rules; do put "$f" "/etc/suricata/rules/et/$(basename "$f")"; done
rm -rf "$ET_TMP"
suricata -T -c /etc/suricata/suricata.yaml >/dev/null
systemctl daemon-reload
systemctl enable suricata.service
if [ "$CHANGED" = 1 ] || ! systemctl is-active --quiet suricata.service; then systemctl restart suricata.service; fi

# Zeek: zeekctl cluster (one worker per bridge), JSON logs. deploy is not a daemon, so a supervisor script keeps the unit alive.
CHANGED=0
put "$S/zeek/node.cfg" /opt/zeek/etc/node.cfg
put "$S/zeek/local.zeek" /opt/zeek/share/zeek/site/local.zeek
sed -i -e 's/^MailConnectionSummary.*/MailConnectionSummary = 0/' -e 's/^MailHostUpDown.*/MailHostUpDown = 0/' /opt/zeek/etc/zeekctl.cfg
put "$S/gd-zeek-supervise.sh" /usr/local/sbin/gd-zeek-supervise 0755
UNIT_TMP="$(mktemp)"
cat > "$UNIT_TMP" <<'UNIT'
[Unit]
Description=Zeek (zeekctl) on the lab bridges
After=docker.service
Wants=docker.service
StartLimitIntervalSec=0

[Service]
# The supervisor exits non-zero if deploy fails or any node dies, so systemd restarts it.
Type=simple
ExecStartPre=/usr/local/sbin/gd-wait-bridges 120
ExecStart=/usr/local/sbin/gd-zeek-supervise
ExecStop=/opt/zeek/bin/zeekctl stop
Restart=on-failure
RestartSec=15

[Install]
WantedBy=multi-user.target
UNIT
put "$UNIT_TMP" /etc/systemd/system/gd-zeek.service
rm -f "$UNIT_TMP"
systemctl daemon-reload
systemctl enable gd-zeek.service
if [ "$CHANGED" = 1 ] || ! systemctl is-active --quiet gd-zeek.service; then systemctl restart gd-zeek.service; fi

# Falco names k8s pods only if it starts after the node's containerd socket exists. On a VM reboot the box
# auto-restarts (restart: unless-stopped) but box-up may not run, and Falco (boot) can win the race. A path
# unit restarts Falco once the socket (re)appears, so pod naming and the kube-system exclusions stay correct.
cat > /etc/systemd/system/gd-falco-k8s.service <<'UNIT'
[Unit]
Description=Restart Falco once the k3s containerd socket exists (pod naming)
[Service]
Type=oneshot
ExecStart=/bin/systemctl restart falco-modern-bpf.service
UNIT
cat > /etc/systemd/system/gd-falco-k8s.path <<'UNIT'
[Unit]
Description=Watch for the k3s containerd socket
[Path]
PathExists=/run/k3s/containerd/containerd.sock
Unit=gd-falco-k8s.service
[Install]
WantedBy=multi-user.target
UNIT
# box-up restarts Falco (after the node) and the path unit restarts it (socket appears); two restarts within
# a second otherwise trip systemd's default start limit and wedge Falco. Restarting Falco is always wanted,
# so drop the rate limit; the sensors-up health gate still catches a Falco that won't stay up.
install -d -m 0755 /etc/systemd/system/falco-modern-bpf.service.d
cat > /etc/systemd/system/falco-modern-bpf.service.d/gd-startlimit.conf <<'UNIT'
[Unit]
StartLimitIntervalSec=0
UNIT
systemctl daemon-reload
systemctl enable gd-falco-k8s.path >/dev/null 2>&1
systemctl start gd-falco-k8s.path

# auditd: execve for everything plus identity and SSH key watches.
put "$S/auditd/gd.rules" /etc/audit/rules.d/gd.rules 0640
augenrules --load >/dev/null
systemctl enable auditd

# Wazuh agent: config tails the four sensor logs; enrolls as gd-lab-vm on first start.
CHANGED=0
# Lab boxes write their own logs here (bind mounts); create the file first so the agent tails it from the start.
install -d -m 0755 /var/log/gd-hosts/gd-ssh && touch /var/log/gd-hosts/gd-ssh/auth.log
install -d -m 0755 /var/log/gd-hosts/gd-k8s && touch /var/log/gd-hosts/gd-k8s/audit.log /var/log/gd-hosts/gd-k8s/policy.json  # S5 box logs (agent tails from line 1)
put "$S/wazuh-agent/ossec.conf" /var/ossec/etc/ossec.conf 0640
chown root:wazuh /var/ossec/etc/ossec.conf
systemctl daemon-reload
systemctl enable wazuh-agent.service
if [ "$CHANGED" = 1 ] || ! systemctl is-active --quiet wazuh-agent.service; then systemctl restart wazuh-agent.service; fi

# Health gate: fail loudly unless everything is really running (bounded 3 min).
fail=""
for i in $(seq 1 36); do
  fail=""
  for u in falco-modern-bpf suricata gd-zeek auditd wazuh-agent; do
    systemctl is-active --quiet "$u.service" || fail="$fail $u(not active)"
  done
  zs="$(/opt/zeek/bin/zeekctl status 2>&1 | awk 'NR>1 && $4!="running"')"
  [ -z "$zs" ] || fail="$fail zeek-nodes-down"
  grep -q "^status='connected'" /var/ossec/var/run/wazuh-agentd.state 2>/dev/null || fail="$fail wazuh-agent(not connected)"
  auditctl -l | grep -q gd_exec || fail="$fail audit-rules-missing"
  [ -z "$fail" ] && break
  sleep 5
done
if [ -n "$fail" ]; then echo "sensors NOT healthy:$fail" >&2; exit 1; fi
echo "sensors up (all units active, zeek nodes running, agent connected)"
