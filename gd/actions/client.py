"""Sends approved actions to the lab executor, HMAC-signed. The only code that loads GD_EXECUTOR_KEY."""
import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path

import httpx

from gd.config import ROOT, Settings

TTL_S = 60
MIN_KEY = 32


def load_key(env_file: Path = ROOT / ".env") -> bytes:
    """GD_EXECUTOR_KEY from the environment, else from .env. Deliberately not a Settings field."""
    key = os.environ.get("GD_EXECUTOR_KEY")
    if key is None and env_file.exists():
        for line in env_file.read_text().splitlines():
            if line.startswith("GD_EXECUTOR_KEY="):
                key = line.split("=", 1)[1].strip()
                break
    if not key or len(key) < MIN_KEY:
        raise RuntimeError(f"GD_EXECUTOR_KEY missing or shorter than {MIN_KEY} chars (set it in .env)")
    return key.encode()


def _post(url: str, data: bytes, headers: dict, timeout: float) -> tuple[int, dict]:
    r = httpx.post(url, content=data, headers=headers, timeout=timeout)
    return r.status_code, r.json()


def send(settings: Settings, action: dict, op: str, key: bytes | None = None, post=None) -> tuple[bool, dict]:
    """Runs `op` ("do" or "undo") for an action row. (ok, result) or (False, {"error": ...}); never raises."""
    params = dict(action.get("params") or {})
    if op == "undo":  # what the executor changed (networks, rule) comes back so it can restore it
        params.update({k: v for k, v in (action.get("result") or {}).items() if k not in ("undo", "error")})
    body = json.dumps({"action_id": action["id"], "op": op, "kind": action["kind"], "target": action["target"],
                       "params": params, "nonce": secrets.token_hex(16), "expires_at": time.time() + TTL_S},
                      sort_keys=True).encode()
    try:
        k = key or load_key()
        sig = hmac.new(k, body, hashlib.sha256).hexdigest()
        status, out = (post or _post)(f"{settings.executor_url}/action", body,
                                      {"Content-Type": "application/json", "X-GD-Signature": sig},
                                      settings.executor_timeout_s)
    except RuntimeError as e:
        return False, {"error": str(e)}
    except Exception as e:  # connection refused, timeout, bad JSON back
        return False, {"error": f"executor unreachable: {type(e).__name__}: {e}"}
    if status == 200 and isinstance(out, dict) and out.get("ok"):
        return True, out.get("result") or {}
    err = out.get("error") if isinstance(out, dict) else None
    partial = out.get("result") if isinstance(out, dict) and isinstance(out.get("result"), dict) else {}
    return False, {"error": err or f"executor answered {status}", **partial}  # partial: what it did change
