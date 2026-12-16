from __future__ import annotations

import time

import httpx

from app.adapters.llm.base import LLMAdapter, LLMResponse


class OpenAICompatibleLLMAdapter(LLMAdapter):
    def __init__(
        self, base_url: str, model: str, api_key: str = "", timeout: float = 300.0
    ) -> None:
        self._model = model
        self._base_url = base_url.rstrip("/")
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        self._http = httpx.Client(
            base_url=self._base_url, headers=headers, timeout=timeout
        )

    def complete(
        self,
        messages: list[dict],
        temperature: float = 0.2,
        max_tokens: int = 1024,
    ) -> LLMResponse:
        payload = {
            "model": self._model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        for attempt in range(3):
            resp = self._http.post("/chat/completions", json=payload)
            if resp.status_code in (429, 502, 503) and attempt < 2:
                time.sleep(4 * (attempt + 1))
                continue
            resp.raise_for_status()
            body = resp.json()
            usage = body.get("usage") or {}
            return LLMResponse(
                content=(body["choices"][0]["message"].get("content") or ""),
                model=body.get("model") or self._model,
                prompt_tokens=int(usage.get("prompt_tokens") or 0),
                completion_tokens=int(usage.get("completion_tokens") or 0),
            )
        raise RuntimeError("Échec après retries")

    def list_models(self) -> list[dict]:
        resp = self._http.get("/models")
        resp.raise_for_status()
        return [
            {
                "id": m["id"],
                "name": m["id"],
                "owned_by": m.get("owned_by"),
                "context_window": 0,
                "max_output": None,
                "features": [],
                "reasoning": False,
                "tpm": None,
            }
            for m in resp.json().get("data", [])
        ]

    def health_check(self) -> bool:
        try:
            self.list_models()
            return True
        except Exception:
            return False
