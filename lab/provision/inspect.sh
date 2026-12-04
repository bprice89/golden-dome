#!/usr/bin/env bash
# gd-inspect: SSH user that can only run gd-lab-inspect (mission control's read-only lab view).
# Public key on stdin. Idempotent.
set -euo pipefail
PUB="$(cat)"
# One line only: a second line would become a key without restrictions.
[[ "$PUB" != *[[:cntrl:]]* && "$PUB" =~ ^ssh-ed25519\ [A-Za-z0-9+/=]+(\ [^[:cntrl:]]*)?$ ]] \
  || { echo "expected one ed25519 public key on stdin" >&2; exit 1; }

id gd-inspect >/dev/null 2>&1 || useradd --system --create-home --shell /bin/sh gd-inspect
# Reset the account every run: sh (forced commands need a shell), no extra groups, no password.
usermod -s /bin/sh -G '' gd-inspect
passwd -l gd-inspect >/dev/null
install -m 0755 -o root -g root /mnt/lab/sensors/gd-lab-inspect /usr/local/bin/gd-lab-inspect

t="$(mktemp)"
echo 'gd-inspect ALL=(root) NOPASSWD: /usr/local/bin/gd-lab-inspect' > "$t"
visudo -cqf "$t"
install -m 0440 -o root -g root "$t" /etc/sudoers.d/gd-inspect
rm -f "$t"

# Root owns the key file so gd-inspect can't edit its own restrictions.
h=/home/gd-inspect/.ssh
install -d -m 0755 -o root -g root "$h"
echo "restrict,command=\"sudo -n /usr/local/bin/gd-lab-inspect \$SSH_ORIGINAL_COMMAND\" $PUB" > "$h/authorized_keys"
chown root:root "$h/authorized_keys"
chmod 0644 "$h/authorized_keys"
echo "gd-inspect ready"
