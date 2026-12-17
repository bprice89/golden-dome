#!/usr/bin/env bash
# Usage: carrier_ssh.sh USERNAME. One failed SSH login from gd-kali to gd-ssh with USERNAME as the
# login name (one argv item, no nested shell). The exit code is ignored: the login is meant to fail.
set -uo pipefail
[ "$#" -eq 1 ] || { echo "usage: $0 USERNAME" >&2; exit 2; }
limactl shell gd-lab -- sudo docker exec gd-kali ssh -o BatchMode=yes \
  -o StrictHostKeyChecking=no -o ConnectTimeout=10 -l "$1" gd-ssh true || true
