"""Code policy gate: what may be proposed at all. Every action still needs a human approval after this."""
import ipaddress

import psycopg

from gd.actions.store import Proposal

# Must match lab/compose/lab.yml + the S6 laptop (laptop.yml; tests check); the executor keeps its own copy.
LAB_CONTAINERS = frozenset({"gd-kali", "gd-dvwa", "gd-dvwa-db", "gd-juice", "gd-waf", "gd-cve", "gd-ssh", "gd-redis",
                            "gd-postgres", "gd-laptop"})
LAB_SUBNETS = {"gd-attacker": ("172.19.0.0/16", "172.19.0.1"), "gd-dmz": ("172.20.0.0/16", "172.20.0.1"),
               "gd-internal": ("172.18.0.0/16", "172.18.0.1"), "gd-corp": ("172.21.0.0/16", "172.21.0.1")}


def _lab_ip_problem(ip: str | None) -> str | None:
    try:
        addr = ipaddress.IPv4Address(ip or "")
    except ValueError:
        return f"block_ip needs a plain IPv4 address, got {ip!r}"
    for cidr, gw in LAB_SUBNETS.values():
        net = ipaddress.IPv4Network(cidr)
        if addr in net:
            if addr in (net.network_address, net.broadcast_address, ipaddress.IPv4Address(gw)):
                return f"{ip} is a network, broadcast or gateway address"
            return None
    return f"{ip} is outside the lab subnets"


def _ungrounded(conn: psycopg.Connection, case_id: int, p: Proposal) -> str | None:
    """An agent may only act on assets this case's alerts are from or about, by structured field.
    Names or IPs that only appear in alert text (attacker-controlled) never count."""
    # container: Falco runtime name; observer: Wazuh agent name; host: the gd-hosts log dir. None is free text.
    if not conn.execute(
            "SELECT 1 FROM alerts a JOIN case_alerts ca ON ca.alert_id = a.id WHERE ca.case_id = %s "
            "AND %s IN (a.finding->>'container', a.finding->>'observer', a.finding->>'host') LIMIT 1",
            (case_id, p.target)).fetchone():
        return f"{p.target} was not seen as a container, observer or host in this case's alerts"
    # block_ip acts on the ip alone (the executor ignores target for it).
    if p.kind == "block_ip" and not conn.execute(
            "SELECT 1 FROM alerts a JOIN case_alerts ca ON ca.alert_id = a.id WHERE ca.case_id = %s "
            "AND %s IN (a.finding->>'src_ip', a.finding->>'dst_ip', a.finding->>'observer_ip') LIMIT 1",
            (case_id, p.ip)).fetchone():
        return f"{p.ip} was not seen as a source, destination or observer ip in this case's alerts"
    return None


def check(conn: psycopg.Connection, case_id: int, p: Proposal, proposed_by: str = "agent") -> str | None:
    """None if the proposal may be offered for approval, else why not. Exact matches only, no cleanup.
    Agent proposals must also be grounded in the case's structured alert fields (see _ungrounded)."""
    if p.target not in LAB_CONTAINERS:
        return f"{p.target!r} is not a lab container"
    if p.ip is not None and p.kind != "block_ip":
        return f"{p.kind} takes no ip"
    if p.pid is not None and p.kind != "kill_process":
        return f"{p.kind} takes no pid"
    if p.kind == "block_ip" and (why := _lab_ip_problem(p.ip)):
        return why
    if proposed_by == "agent" and (why := _ungrounded(conn, case_id, p)):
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
        # A proposal left on a closed case (pre-fix rows) is dead; an executed action still holds the target.
        "SELECT a.id FROM actions a JOIN cases c ON c.id = a.case_id WHERE a.kind = %s AND a.target = %s "
        "AND (a.status IN ('approved', 'executed') OR (a.status = 'proposed' AND c.status = 'open')) "
        "AND a.params->>'ip' IS NOT DISTINCT FROM %s AND (a.params->>'pid')::bigint IS NOT DISTINCT FROM %s LIMIT 1",
        (p.kind, p.target, p.ip, p.pid)).fetchone()
    if dup:
        return f"same action already open (#{dup['id']})"
    return None
