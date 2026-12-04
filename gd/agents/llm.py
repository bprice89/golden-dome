"""LLM behind a small interface, so the triage code doesn't care which model runs it."""
import json
from typing import Protocol

import httpx
from pydantic import BaseModel


class LLMResult(BaseModel):
    data: dict
    input_tokens: int
    output_tokens: int
    model: str


class TriageLLM(Protocol):
    model: str

    def complete_json(self, system: str, user: str, schema: dict) -> LLMResult: ...


class OllamaLLM:
    """Local Ollama, output constrained to a JSON schema. Bound to 127.0.0.1 only."""

    def __init__(self, url: str, model: str, timeout_s: float = 180, num_ctx: int | None = None,
                 transport: httpx.BaseTransport | None = None):
        self.model, self.num_ctx = model, num_ctx
        self._client = httpx.Client(base_url=url, timeout=timeout_s, transport=transport)

    def complete_json(self, system: str, user: str, schema: dict) -> LLMResult:
        r = self._client.post("/api/chat", json={
            "model": self.model, "stream": False, "think": False, "format": schema,
            "options": {"temperature": 0, **({"num_ctx": self.num_ctx} if self.num_ctx else {})},
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        })
        r.raise_for_status()
        body = r.json()

        try:
            data = json.loads(body["message"]["content"])
        except (json.JSONDecodeError, KeyError):
            data = {"_unparseable": body.get("message", {}).get("content", "")[:2000]}
        return LLMResult(data=data if isinstance(data, dict) else {"_not_object": data},
                         input_tokens=body.get("prompt_eval_count", 0),
                         output_tokens=body.get("eval_count", 0), model=body.get("model", self.model))
