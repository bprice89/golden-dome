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
add_repo falco https://falco.org/repo/falcosecurity-packages.asc \
  478B2FBBC75F4237B731DA4365106822B35B1B1F "https://download.falco.org/packages/deb stable main"
add_repo wazuh https://packages.wazuh.com/key/GPG-KEY-WAZUH \
  0DCFCA5547B19D2A6099506096B3EE5F29111145 "https://packages.wazuh.com/4.x/apt/ stable main"
add_repo zeek "https://download.opensuse.org/repositories/security:/zeek/xUbuntu_${CODENAME_VER}/Release.key" \
  F9FA0223B56B116C363737EF5DA57BDD6DD785CA "https://download.opensuse.org/repositories/security:/zeek/xUbuntu_${CODENAME_VER}/ /"
apt-get update -y

# Wazuh agent: the manager address and name are set at install time so it enrolls on first start.
WAZUH_MANAGER=127.0.0.1 WAZUH_AGENT_NAME=gd-lab-vm \
  apt-get install -y "wazuh-agent=${WAZUH_AGENT_APT_VERSION}"
apt-get install -y --no-install-recommends "falco=${FALCO_APT_VERSION}" \
  "suricata=${SURICATA_APT_VERSION}" "zeek=${ZEEK_APT_VERSION}"
apt-mark hold wazuh-agent falco suricata zeek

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
dropin wazuh-agent

# Falco: modern eBPF, JSON to /var/log/falco/events.json. falcoctl would auto-update rules, so mask it.
install -d -m 0755 /var/log/falco
put "$S/falco/falco.yaml" /etc/falco/falco.yaml
put "$S/falco/gd_rules.yaml" /etc/falco/rules.d/gd_rules.yaml
systemctl mask falcoctl-artifact-follow.service
systemctl enable falco-modern-bpf.service
[ "$CHANGED" = 0 ] || systemctl restart falco-modern-bpf.service

# Suricata: local rules only (no suricata-update), af-packet on the lab bridges.
CHANGED=0
put "$S/suricata/suricata.yaml" /etc/suricata/suricata.yaml
put "$S/suricata/local.rules" /etc/suricata/rules/local.rules
suricata -T -c /etc/suricata/suricata.yaml >/dev/null
systemctl daemon-reload
systemctl enable suricata.service
if [ "$CHANGED" = 1 ] || ! systemctl is-active --quiet suricata.service; then systemctl restart suricata.service; fi

# Zeek: zeekctl cluster (one worker per bridge), JSON logs. deploy is not a daemon, so wrap it in a oneshot unit.
CHANGED=0
put "$S/zeek/node.cfg" /opt/zeek/etc/node.cfg
put "$S/zeek/local.zeek" /opt/zeek/share/zeek/site/local.zeek
sed -i -e 's/^MailConnectionSummary.*/MailConnectionSummary = 0/' -e 's/^MailHostUpDown.*/MailHostUpDown = 0/' /opt/zeek/etc/zeekctl.cfg
cat > /etc/systemd/system/gd-zeek.service <<'UNIT'
[Unit]
Description=Zeek (zeekctl) on the lab bridges
After=docker.service
Wants=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
TimeoutStartSec=300
ExecStartPre=/usr/local/sbin/gd-wait-bridges 120
ExecStart=/opt/zeek/bin/zeekctl deploy
ExecStop=/opt/zeek/bin/zeekctl stop

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable gd-zeek.service
if [ "$CHANGED" = 1 ] || ! systemctl is-active --quiet gd-zeek.service; then systemctl restart gd-zeek.service; fi

# auditd: execve for everything plus identity and SSH key watches.
put "$S/auditd/gd.rules" /etc/audit/rules.d/gd.rules 0640
augenrules --load >/dev/null
systemctl enable auditd

# Wazuh agent: config tails the four sensor logs; enrolls as gd-lab-vm on first start.
CHANGED=0
put "$S/wazuh-agent/ossec.conf" /var/ossec/etc/ossec.conf 0640
chown root:wazuh /var/ossec/etc/ossec.conf
systemctl daemon-reload
systemctl enable wazuh-agent.service
if [ "$CHANGED" = 1 ] || ! systemctl is-active --quiet wazuh-agent.service; then systemctl restart wazuh-agent.service; fi
echo "sensors up"
