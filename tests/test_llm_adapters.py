from __future__ import annotations

import json

import httpx
import pytest

from app.adapters.llm import groq_adapter
from app.adapters.llm.base import LLMResponse
from app.adapters.llm.groq_adapter import GroqLLMAdapter, RequeteTropGrosse
from app.adapters.llm.openai_compat_adapter import OpenAICompatibleLLMAdapter

TPM = "Error code: 429 - rate_limit_exceeded: Limit 6000, Used 5800, Requested 900 tokens per minute (TPM)"
TPD = "Error code: 429 - rate_limit_exceeded: Limit 500000, Used 499990 tokens per day (TPD)"
TOO_LARGE = "Error code: 413 - Request too large for model: Limit 6000, Requested 9100"


@pytest.mark.parametrize(
    "message,rate,daily,too_large",
    [
        (TPM, True, False, False),
        (TPD, True, True, False),
        (TOO_LARGE, False, False, True),
        ("Error code: 500 - internal server error", False, False, False),
    ],
)
def test_groq_error_classification(message, rate, daily, too_large):
    exc = RuntimeError(message)
    assert groq_adapter._est_rate_limit(exc) is rate
    assert groq_adapter._est_quota_journalier(exc) is daily
    assert groq_adapter._est_requete_trop_grosse(exc) is too_large


class _Script:
    def __init__(self, outcomes):
        self.outcomes = list(outcomes)
        self.models: list[str] = []

    def __call__(self, modele, messages, temperature, max_tokens):
        self.models.append(modele)
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return LLMResponse(content=outcome, model=modele)


@pytest.fixture
def adapter(monkeypatch):
    sleeps: list[float] = []
    monkeypatch.setattr(groq_adapter.time, "sleep", sleeps.append)
    a = GroqLLMAdapter(api_key="test", model="primary", fallback_model="fallback")
    a.sleeps = sleeps
    return a


def test_tpm_spike_waits_then_succeeds(adapter):
    adapter._appeler = _Script([RuntimeError(TPM), RuntimeError(TPM), "ok"])
    assert adapter.complete([]).content == "ok"
    assert adapter.sleeps == [8, 16]
    assert adapter._appeler.models == ["primary"] * 3


def test_daily_quota_switches_to_fallback_without_waiting(adapter):
    adapter._appeler = _Script([RuntimeError(TPD), "ok"])
    resp = adapter.complete([])
    assert resp.content == "ok" and resp.model == "fallback"
    assert adapter.sleeps == []


def test_request_too_large_fails_fast_after_fallback(adapter):
    adapter._appeler = _Script([RuntimeError(TOO_LARGE), RuntimeError(TOO_LARGE)])
    with pytest.raises(RequeteTropGrosse):
        adapter.complete([])
    assert adapter.sleeps == []
    assert adapter._appeler.models == ["primary", "fallback"]


def test_request_too_large_recovers_on_larger_fallback(adapter):
    adapter._appeler = _Script([RuntimeError(TOO_LARGE), "ok"])
    assert adapter.complete([]).model == "fallback"


def test_other_errors_are_not_retried(adapter):
    adapter._appeler = _Script([RuntimeError("Error code: 500")])
    with pytest.raises(RuntimeError):
        adapter.complete([])
    assert adapter.sleeps == []


def test_fallback_identical_to_primary_is_disabled():
    a = GroqLLMAdapter(api_key="test", model="same", fallback_model="same")
    assert a._fallback_model is None


def _openai_adapter(handler) -> OpenAICompatibleLLMAdapter:
    a = OpenAICompatibleLLMAdapter(
        base_url="http://llm.local/v1", model="m", api_key="k"
    )
    a._http = httpx.Client(
        base_url="http://llm.local/v1",
        headers={"Authorization": "Bearer k"},
        transport=httpx.MockTransport(handler),
    )
    return a


def test_openai_compatible_completion_and_models(monkeypatch):
    monkeypatch.setattr(
        "app.adapters.llm.openai_compat_adapter.time.sleep", lambda s: None
    )
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.path.endswith("/models"):
            return httpx.Response(
                200, json={"data": [{"id": "qwen2.5:14b", "owned_by": "local"}]}
            )
        if len(seen) == 1:
            return httpx.Response(503)
        body = json.loads(request.content)
        assert body["model"] == "m" and body["max_tokens"] == 64
        return httpx.Response(
            200,
            json={
                "model": "m",
                "choices": [{"message": {"content": '{"action": "conclude"}'}}],
                "usage": {"prompt_tokens": 30, "completion_tokens": 12},
            },
        )

    a = _openai_adapter(handler)
    resp = a.complete([{"role": "user", "content": "x"}], max_tokens=64)
    assert resp.total_tokens == 42 and "conclude" in resp.content
    assert seen[0].headers["authorization"] == "Bearer k"
    assert [m["id"] for m in a.list_models()] == ["qwen2.5:14b"]
    assert a.health_check()
