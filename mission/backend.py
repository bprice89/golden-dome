"""THROWAWAY SPIKE: read-only mission-control backend. Binds 127.0.0.1 only; holds Wazuh creds."""
import json
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests" / "lab"))
from wazuh_client import indexer_search  # noqa: E402  (same creds/URL pattern as the lab tests)

STATIC = Path(__file__).parent / "static"
PORT = 8900
VM = "gd-lab"
NODES = {  # name -> networks (from lab/compose/lab.yml)
    "gd-kali": ["attacker"], "gd-dvwa": ["attacker", "dmz", "internal"],
    "gd-dvwa-db": ["dmz"], "gd-juice": ["attacker", "dmz"], "gd-cve": ["attacker", "dmz"],
    "gd-ssh": ["internal"], "gd-redis": ["internal"], "gd-postgres": ["internal"],
}
S1 = yaml.safe_load((ROOT / "scenarios/S1/expected.yaml").read_text())["steps"]
_cache: dict = {}


def cached(key, ttl, fn):
    t, v = _cache.get(key, (0, None))
    if time.time() - t > ttl:
        v = fn()
        _cache[key] = (time.time(), v)
    return v


def since(w):
    return {"range": {"@timestamp": {"gte": f"now-{w}"}}}


def agg(index, query, aggs):
    """Aggregation-only search via the same indexer client plumbing."""
    import wazuh_client as wc
    e = wc._env()
    with wc._client(auth=(e["WAZUH_INDEXER_USER"], e["WAZUH_INDEXER_PASSWORD"])) as c:
        r = c.post(f"{wc.INDEXER}/{index}/_search", json={"query": query, "size": 0, "aggs": aggs})
        r.raise_for_status()
        return r.json()


def scoreboard():
    r = agg("wazuh-alerts-*", since("1h"), {
        "agents": {"terms": {"field": "agent.name", "size": 50}},
        "tech": {"terms": {"field": "rule.mitre.id", "size": 200}},
        "maxlvl": {"max": {"field": "rule.level"}}})
    a = r["aggregations"]
    return {"total_alerts_1h": r["hits"]["total"]["value"],
            "agents": [b["key"] for b in a["agents"]["buckets"]],
            "distinct_techniques": len(a["tech"]["buckets"]),
            "max_level": a["maxlvl"]["value"]}


def alerts():
    hits = indexer_search("wazuh-alerts-*", {"match_all": {}}, size=30)
    hits.sort(key=lambda d: d["@timestamp"], reverse=True)
    return [{"time": d["@timestamp"], "agent": d.get("agent", {}).get("name"),
             "level": d["rule"]["level"], "description": d["rule"]["description"]} for d in hits]


def dvwa_ip():
    def f():
        o = subprocess.run(["limactl", "shell", VM, "--", "sudo", "docker", "network", "inspect", "gd-internal",
                            "--format", '{{range .Containers}}{{if eq .Name "gd-dvwa"}}{{.IPv4Address}}{{end}}{{end}}'],
                           capture_output=True, text=True, timeout=20).stdout.strip()
        return o.split("/")[0]
    return cached("dvwa_ip", 300, f)


def step_query(item, window):
    ip = dvwa_ip()
    must = [{"match_phrase": {"agent.name": item.get("agent_name", "gd-lab-vm")}}, since(window)]
    if item.get("location_contains"):
        must.append({"wildcard": {"location": f"*{item['location_contains']}*"}})
    texts = item.get("text_contains", [])
    for t in ([texts] if isinstance(texts, str) else texts):
        # Per-run marker is unknown here: drop it; keep the stable part of the phrase.
        if t == "{marker}":
            continue
        t = t.replace("{dvwa_ip}", ip).replace("cred.{marker}", "/tmp/cred.").replace("crontab.{marker}", "crontab.")
        must.append({"match_phrase": {"full_log": t}})
    for f, v in item.get("field_equals", {}).items():
        must.append({"term": {f: ip if v == "{dvwa_ip}" else v}})
    return {"bool": {"must": must}}


def timeline(window="2h"):
    out = []
    for s in S1:
        hit = None
        for item in s["expect_any"]:
            idx = "wazuh-alerts-*" if item["index"] == "alerts" else "wazuh-archives-*"
            try:
                h = indexer_search(idx, step_query(item, window), size=1)
            except Exception:
                h = []
            if h:
                hit = h[0]["@timestamp"]
                break
        out.append({"step": s["name"], "technique": s["technique"], "host": s["host"],
                    "detected": hit is not None, "last_seen": hit})
    return out


def heatmap():
    """Technique lit if (a) rule.mitre.id in alerts (24h) or (b) its S1 step's expected signature matched."""
    r = agg("wazuh-alerts-*", since("24h"), {"t": {"terms": {"field": "rule.mitre.id", "size": 200}}})
    mitre = {b["key"]: b["doc_count"] for b in r["aggregations"]["t"]["buckets"]}
    tl = {t["technique"]: t for t in cached("tl24", 10, lambda: timeline("24h"))}
    return [{"technique": s["technique"], "step": s["name"],
             "via_mitre_field": mitre.get(s["technique"], 0),
             "via_step_signature": tl[s["technique"]]["detected"] if s["technique"] in tl else False,
             "lit": mitre.get(s["technique"], 0) > 0 or tl[s["technique"]]["detected"]} for s in S1], \
        {"seen_mitre_ids_24h": mitre}


def nodes():
    def ps():
        o = subprocess.run(["limactl", "shell", VM, "--", "sudo", "docker", "ps", "-a",
                            "--format", "{{.Names}}|{{.State}}|{{.Status}}"],
                           capture_output=True, text=True, timeout=20).stdout
        return {l.split("|")[0]: l.split("|")[1:] for l in o.splitlines() if "|" in l}
    state = cached("ps", 4, ps)
    r = agg("wazuh-alerts-*", since("15m"), {
        "c": {"terms": {"field": "data.output_fields.container.name", "size": 50}},
        "a": {"terms": {"field": "agent.name", "size": 50}}})["aggregations"]
    alerted = {b["key"]: b["doc_count"] for b in r["c"]["buckets"] + r["a"]["buckets"]}
    return [{"name": n, "networks": nets, "state": state.get(n, ["unknown", ""])[0],
             "status": state.get(n, ["", ""])[1], "recent_alerts_15m": alerted.get(n, 0)}
            for n, nets in NODES.items()]


ROUTES = {
    "/api/scoreboard": scoreboard, "/api/alerts": alerts, "/api/timeline": timeline,
    "/api/heatmap": lambda: dict(zip(("techniques", "meta"), heatmap())), "/api/nodes": nodes,
}
TYPES = {".html": "text/html", ".js": "text/javascript", ".css": "text/css"}


class H(BaseHTTPRequestHandler):  # GET only: no other verb is implemented
    def _send(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path.split("?")[0]
        if p in ROUTES:
            try:
                self._send(200, json.dumps(ROUTES[p]()).encode(), "application/json")
            except Exception as e:  # surface real failures; never fake data
                self._send(502, json.dumps({"error": type(e).__name__, "detail": str(e)[:200]}).encode(),
                           "application/json")
            return
        f = STATIC / ("index.html" if p == "/" else p.lstrip("/"))
        if f.resolve().parent == STATIC.resolve() and f.is_file():
            self._send(200, f.read_bytes(), TYPES.get(f.suffix, "application/octet-stream"))
        else:
            self._send(404, b"not found", "text/plain")

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    print(f"mission control: http://127.0.0.1:{PORT}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
