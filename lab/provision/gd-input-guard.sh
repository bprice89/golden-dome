#!/bin/sh
# Lab containers may not open connections to the VM itself (sshd, mDNS, anything on 0.0.0.0). Replies to the
# VM's own connections still pass. By interface name, so it holds before the bridges exist. Idempotent.
set -eu
BRIDGES="gd-attacker gd-dmz gd-internal gd-corp gd-laptop-mgmt"
for ipt in iptables ip6tables; do
  $ipt -N GD-INPUT 2>/dev/null || true
  # One restore commit rebuilds the chain atomically: no window with the DROPs gone on a re-run.
  { echo '*filter'; echo ':GD-INPUT - [0:0]'
    echo '-A GD-INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN'
    for b in $BRIDGES; do echo "-A GD-INPUT -i $b -j DROP"; done
    echo COMMIT; } | "$ipt-restore" --noflush
  $ipt -C INPUT -j GD-INPUT 2>/dev/null || $ipt -I INPUT -j GD-INPUT
done
