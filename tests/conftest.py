from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from app.adapters.llm.base import LLMAdapter, LLMResponse
from app.adapters.siem.replay_adapter import ReplaySIEMAdapter

FIXED_NOW = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)


class ScriptedLLM(LLMAdapter):
    def __init__(self, replies: list, tokens_per_call: int = 100) -> None:
        self._model = "scripted"
        self._replies = list(replies)
        self._tokens = tokens_per_call
        self.calls: list[list[dict]] = []

    def complete(self, messages, temperature=0.2, max_tokens=1024) -> LLMResponse:
        self.calls.append([dict(m) for m in messages])
        reply = self._replies.pop(0) if self._replies else self._replies_exhausted()
        content = reply if isinstance(reply, str) else json.dumps(reply)
        return LLMResponse(
            content=content,
            model=self._model,
            prompt_tokens=self._tokens // 2,
            completion_tokens=self._tokens // 2,
        )

    def _replies_exhausted(self):
        return {"action": "tool", "tool": "query_entity_history", "params": {}}

    def health_check(self) -> bool:
        return True


def tool_call(tool: str, thought: str = "", **params) -> dict:
    return {"thought": thought, "action": "tool", "tool": tool, "params": params}


def conclusion(verdict: str, confidence: float, severity: str, **extra) -> dict:
    return {
        "thought": "conclusion",
        "action": "conclude",
        "verdict": verdict,
        "confidence": confidence,
        "severity": severity,
        "rationale": extra.pop("rationale", "Preuves suffisantes."),
        "mitre": extra.pop("mitre", []),
        "recommendations": extra.pop("recommendations", []),
        "open_questions": extra.pop("open_questions", []),
        **extra,
    }


@pytest.fixture(scope="session")
def replay() -> ReplaySIEMAdapter:
    return ReplaySIEMAdapter("client-test", now=FIXED_NOW)


@pytest.fixture(scope="session")
def replay_alerts(replay):
    return replay.fetch_alerts(since=datetime(2000, 1, 1, tzinfo=timezone.utc))
