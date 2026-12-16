"""Code policy gate: what may be proposed at all. Every action still needs a human approval after this."""
import ipaddress

import psycopg

from gd.actions.store import Proposal

# Must match lab/compose/lab.yml + the S6 laptop (laptop.yml; tests check); the executor keeps its own copy.
LAB_CONTAINERS = frozenset({"gd-kali", "gd-dvwa", "gd-dvwa-db", "gd-juice", "gd-cve", "gd-ssh", "gd-redis",
                            "gd-postgres", "gd-laptop"})
LAB_SUBNETS = {"gd-attacker": ("172.19.0.0/16", "172.19.0.1"), "gd-dmz": ("172.20.0.0/16", "172.20.0.1"),
               "gd-internal": ("172.18.0.0/16", "172.18.0.1"), "gd-corp": ("172.21.0.0/16", "172.21.0.1")}
# Lab plumbing that block_ip must never hit: the S6 laptop's Wazuh relay (lab/compose/laptop.yml).
RESERVED_IPS = frozenset({"172.21.250.2"})


def _lab_ip_problem(ip: str | None) -> str | None:
    try:
        addr = ipaddress.IPv4Address(ip or "")
    except ValueError:
        return f"block_ip needs a plain IPv4 address, got {ip!r}"
    if str(addr) in RESERVED_IPS:
        return f"{ip} is lab plumbing (reserved)"
    for cidr, gw in LAB_SUBNETS.values():
        net = ipaddress.IPv4Network(cidr)
        if addr in net:
            if addr in (net.network_address, net.broadcast_address, ipaddress.IPv4Address(gw)):
                return f"{ip} is a network, broadcast or gateway address"
            return None
    return f"{ip} is outside the lab subnets"


def check(conn: psycopg.Connection, case_id: int, p: Proposal) -> str | None:
    """None if the proposal may be offered for approval, else why not. Exact matches only, no cleanup."""
    if p.target not in LAB_CONTAINERS:
        return f"{p.target!r} is not a lab container"
    if p.ip is not None and p.kind != "block_ip":
        return f"{p.kind} takes no ip"
    if p.pid is not None and p.kind != "kill_process":
        return f"{p.kind} takes no pid"
    if p.kind == "block_ip" and (why := _lab_ip_problem(p.ip)):
        return why
    if p.kind == "kill_process":
        if p.pid is None or p.pid <= 1:
            return "kill_process needs a pid above 1"
        seen = conn.execute(
            "SELECT 1 FROM alerts a JOIN case_alerts ca ON ca.alert_id = a.id WHERE ca.case_id = %s "
            "AND a.finding->>'container' = %s AND (a.finding->>'pid')::bigint = %s LIMIT 1",
            (case_id, p.target, p.pid)).fetchone()
        if not seen:
            return f"pid {p.pid} was not seen on {p.target} in this case's alerts"
    dup = conn.execute(
        "SELECT id FROM actions WHERE kind = %s AND target = %s AND status IN ('proposed', 'approved', 'executed') "
        "AND params->>'ip' IS NOT DISTINCT FROM %s AND (params->>'pid')::bigint IS NOT DISTINCT FROM %s LIMIT 1",
        (p.kind, p.target, p.ip, p.pid)).fetchone()
    if dup:
        return f"same action already open (#{dup['id']})"
    return None
