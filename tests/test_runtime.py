from __future__ import annotations

import threading

import pytest

from app.api import runtime
from app.core.registry import ClientConfig, SIEMType

CLIENT = ClientConfig(
    client_id="client-runtime",
    name="runtime",
    siem_type=SIEMType.REPLAY,
    siem_url="",
    siem_username="",
    siem_password="",
    db_schema="client_runtime",
)


class _Repo:
    def __init__(self, client):
        pass

    def list_cases(self):
        return [{"id": 1, "status": "pending"}]

    def reset_cases_to_pending(self, only_status=None):
        return 0


@pytest.fixture
def isolated_runtime(monkeypatch):
    monkeypatch.setattr(runtime, "AlertRepository", _Repo)
    monkeypatch.setattr(runtime, "get_llm", lambda model=None: None)
    release = threading.Event()

    def fake_executer(client, run):
        release.wait(5)
        run.status = "finished"

    monkeypatch.setattr(runtime, "_executer", fake_executer)
    runtime._runs.pop(CLIENT.client_id, None)
    yield release
    release.set()
    runtime._runs.pop(CLIENT.client_id, None)


def test_concurrent_starts_accept_exactly_one(isolated_runtime):
    barrier = threading.Barrier(6)
    accepted, refused = [], []

    def start():
        barrier.wait()
        try:
            accepted.append(runtime.start_run(CLIENT))
        except RuntimeError:
            refused.append(1)

    threads = [threading.Thread(target=start) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(accepted) == 1 and len(refused) == 5
    assert runtime.is_running(CLIENT.client_id)
    assert runtime.request_stop(CLIENT.client_id)


def test_missing_groq_key_is_reported_before_any_run(monkeypatch):
    monkeypatch.setattr(runtime.settings, "llm_provider", "groq")
    monkeypatch.setattr(runtime.settings, "groq_api_key", "")
    runtime._llm.clear()
    with pytest.raises(RuntimeError, match="GROQ_API_KEY"):
        runtime.start_run(CLIENT)
    assert not runtime.is_running(CLIENT.client_id)


def test_openai_provider_needs_no_groq_key(monkeypatch):
    monkeypatch.setattr(runtime.settings, "llm_provider", "ollama")
    monkeypatch.setattr(runtime.settings, "groq_api_key", "")
    runtime._llm.clear()
    llm = runtime.get_llm("qwen2.5:14b")
    assert llm._model == "qwen2.5:14b" and runtime.fallback_model() is None
    runtime._llm.clear()
