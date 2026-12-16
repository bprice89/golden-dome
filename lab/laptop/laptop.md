# S6 laptop box

A simulated employee laptop (`gd-laptop`) gets phished, then the attacker pivots to the internal ssh server
with alice's stolen key. Design: `docs/superpowers/specs/2026-12-16-s6-laptop-box-design.md`.

```sh
make lab-up wazuh-up sensors-up   # once per VM
make laptop-up                    # once; survives restarts after that
make s6                           # runs the 5-step chain
make box-score SCEN=S6            # scores it (also on mission control: Attack run, S6)
make laptop-down                  # removes it; keeps alice's home, revokes her key on gd-ssh
```

## What it is

- A Linux container standing in for a managed endpoint, with the agents a fleet runs: the Wazuh agent
  (enrolled as `gd-laptop`) and osquery. The user is `alice` (uid 2000, no capabilities).
- The agent reaches the manager only through `gd-wazuh-relay`, which forwards agent events (1514) and
  nothing else, over `gd-laptop-mgmt`. There's no enrollment port: the manager enrolls without a password and lets a name be
  re-taken, so an attacker on the laptop could otherwise re-enroll as `gd-lab-vm` and cut off its alerts.
  `laptop-up` issues gd-laptop's key and mounts it read-only (root:wazuh 0640, unreadable to alice).
- The VM's auditd also watches alice's private key. Her home is bind-mounted from `/var/lib/gd-laptop/home`.

## Network

| Network | Why |
|---|---|
| `gd-corp` 172.21.0.0/16 (internal) | the corporate LAN; laptop 172.21.250.10 |
| `gd-attacker` | the internet side, where the phish and the beacon go |
| `gd-laptop-mgmt` 172.22.0.0/24 (internal) | the agent's link to the relay only; laptop 172.22.0.10, relay 172.22.0.2 |

Containment's isolate cuts `gd-corp` and `gd-attacker` but not `gd-laptop-mgmt`, like real EDR isolation:
the laptop is off the network, and its agent keeps reporting. Undo puts it back at its fixed IPs.

The laptop is not on `gd-internal`. The `gd-laptop-hop` service on the VM opens one path, laptop to
gd-ssh:22, and re-applies it whenever gd-ssh or the laptop starts, so restarts don't break it. Containment
blocks still win: the hop's firewall rule sits below them.

## Detections

| Step | Rule | Source |
|---|---|---|
| initial_access | 100301 | osquery: the mail opener spawned a shell |
| persistence | 100302 | osquery: a new crontab line or autostart entry |
| credential_access | 100303 / 100310 | osquery file read / auditd watch on the key |
| command_and_control | 100304 / 100306 | osquery: a shell (or a shell's child) holds an outbound socket |
| lateral_movement | 5715 | gd-ssh auth.log: `Accepted publickey ... from 172.21.250.10` |

About 9 laptop alerts per run, one per behavior. Only 100306 is capped (once per 2 min), because each child of
a beaconing shell reports the same inherited socket; capping the scored rules could hide a back-to-back re-run.
A quick ssh can finish between osquery's polls; gd-ssh's log covers the pivot. Changing
`lab/sensors/osquery/osquery.conf` needs `docker restart gd-laptop`.
