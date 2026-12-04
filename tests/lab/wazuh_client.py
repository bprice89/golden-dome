"""Tiny Wazuh indexer/API client for lab tests. Creds come from the repo .env."""
import time
import warnings
from pathlib import Path

import httpx

INDEXER = "https://127.0.0.1:9200"
API = "https://127.0.0.1:55000"


def _env() -> dict:
    out = {}
    for line in (Path(__file__).resolve().parents[2] / ".env").read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def _client(**kw) -> httpx.Client:
    # Lab certs are self-signed; silence only the unverified-HTTPS warning.
    warnings.filterwarnings("ignore", message=r"Unverified HTTPS request")
    return httpx.Client(verify=False, timeout=30, **kw)


def indexer_get(path: str) -> httpx.Response:
    e = _env()
    with _client(auth=(e["WAZUH_INDEXER_USER"], e["WAZUH_INDEXER_PASSWORD"])) as c:
        return c.get(f"{INDEXER}{path}")


def indexer_search(index: str, query: dict, size: int = 50) -> list[dict]:
    e = _env()
    with _client(auth=(e["WAZUH_INDEXER_USER"], e["WAZUH_INDEXER_PASSWORD"])) as c:
        r = c.post(f"{INDEXER}/{index}/_search", json={"query": query, "size": size})
        r.raise_for_status()
        return [h["_source"] for h in r.json()["hits"]["hits"]]


def wazuh_api(path: str) -> dict:
    e = _env()
    with _client() as c:
        r = c.post(f"{API}/security/user/authenticate?raw=true",
                   auth=(e["WAZUH_API_USER"], e["WAZUH_API_PASSWORD"]))
        r.raise_for_status()
        r = c.get(f"{API}{path}", headers={"Authorization": f"Bearer {r.text}"})
        r.raise_for_status()
        return r.json()


def wait_for_doc(index: str, query: dict, timeout_s: int = 300) -> dict:
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            hits = indexer_search(index, query, size=1)
            if hits:
                return hits[0]
        except httpx.HTTPError:
            pass  # index not created yet or indexer still starting
        if time.monotonic() > deadline:
            raise TimeoutError(f"no doc in {index} for {query} after {timeout_s}s")
        time.sleep(10)
