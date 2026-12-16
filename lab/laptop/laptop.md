# S6 laptop box

A simulated employee laptop (`gd-laptop`) gets phished, then the attacker pivots to the internal ssh server
with alice's stolen key. Design: `docs/superpowers/specs/2026-12-16-s6-laptop-box-design.md`.

```sh
make lab-up wazuh-up sensors-up   # once per VM
make laptop-up                    # idempotent; re-run after make lab-up recreates gd-ssh
make s6                           # runs the 5-step chain
make box-score SCEN=S6            # scores it (also on mission control: Attack run, S6)
make laptop-down                  # keeps alice's home and key
```

## What it is

- A Linux container standing in for a managed endpoint. It runs osquery, the same cross-platform sensor a
  fleet runs. The user is `alice` (uid 2000, no capabilities).
- No Wazuh agent runs inside it. osquery writes to `/var/log/gd-hosts/gd-laptop/`, and the VM's agent ships
  that file, the same way it ships gd-ssh's auth.log. The manager only listens on the VM's loopback, and
  opening it to the corp bridge would expose it to the box the attacker controls.
- The VM's auditd also watches alice's private key file. Her home is bind-mounted from
  `/var/lib/gd-laptop/home`.

## Network

| Network | Why |
|---|---|
| `gd-corp` 172.21.0.0/16 (internal) | the corporate LAN; laptop at 172.21.250.10 |
| `gd-attacker` | the internet side, where the phish and the beacon go |

The laptop is not on `gd-internal`. `laptop-up.sh` adds one hop: a /32 route on each side, plus a
`GD-LAPTOP` chain in `DOCKER-USER` that allows laptop to gd-ssh:22 and its replies, nothing else.
`tests/lab/test_isolation.py` checks that the hop works and that redis, postgres, dvwa and other gd-ssh
ports stay blocked.

## Detections

| Step | Rule | Source |
|---|---|---|
| initial_access | 100301 | osquery: the mail opener spawned a shell |
| persistence | 100302 | osquery: a new crontab line or autostart entry |
| credential_access | 100303 / 100310 | osquery file_events / auditd watch on the key |
| command_and_control | 100304 / 100306 | osquery: a shell (or a shell's child) holds an outbound socket |
| lateral_movement | 5715 | gd-ssh auth.log: `Accepted publickey ... from 172.21.250.10` |

osquery polls every 3-5 s, so very short connections, like a quick ssh, can slip between polls. The ssh
log covers the pivot. Changing `lab/sensors/osquery/osquery.conf` needs `docker restart gd-laptop`, then
`make laptop-up` again, because a restart drops the route.
