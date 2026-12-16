from __future__ import annotations

import uuid

import pytest

from app.adapters.llm.base import LLMAdapter, LLMResponse
from app.adapters.siem.replay_adapter import ReplaySIEMAdapter
from app.core.registry import ClientConfig, SIEMType
from app.ingestion.collector import Collector
from app.storage.db import get_connection
from app.storage.repository import AlertRepository
from app.worker.worker import Worker
from evaluation.runner import evaluate_persisted, metrics_dict
from tests.conftest import conclusion, tool_call

pytestmark = pytest.mark.integration


def _db_available() -> bool:
    try:
        conn = get_connection()
        conn.close()
        return True
    except Exception:
        return False


class RuleBasedLLM(LLMAdapter):
    _model = "rule-based-test-double"

    def complete(self, messages, temperature=0.2, max_tokens=1024) -> LLMResponse:
        import json

        context = messages[1]["content"]
        already_inspected = any(
            "Résultat de inspect_raw_events" in m["content"] for m in messages[2:]
        )
        if "LSASS" in context and not already_inspected:
            reply = tool_call(
                "inspect_raw_events",
                entity_type="host",
                value="workstation5.theshire.local",
                event_code="10",
                target_process="lsass.exe",
            )
        elif "whoami" in context or "OfficeC2R" in context:
            reply = conclusion("false_positive", 0.8, "low")
        else:
            reply = conclusion("true_positive", 0.9, "high", mitre=["T1003.001"])
        return LLMResponse(json.dumps(reply), self._model, 50, 50)

    def health_check(self) -> bool:
        return True


@pytest.fixture
def client():
    if not _db_available():
        pytest.skip("PostgreSQL injoignable")
    schema = f"test_{uuid.uuid4().hex[:8]}"
    cfg = ClientConfig(
        client_id="client-it",
        name="integration",
        siem_type=SIEMType.REPLAY,
        siem_url="",
        siem_username="",
        siem_password="",
        db_schema=schema,
    )
    AlertRepository(cfg).ensure_schema()
    yield cfg
    conn = get_connection()
    with conn.cursor() as cur:
        cur.execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
    conn.commit()
    conn.close()


def test_full_pipeline(client):
    replay = ReplaySIEMAdapter(client.client_id)
    repo = AlertRepository(client)
    collected = Collector(client, replay, repo=repo).collect_once()
    assert collected["new_cases"] == 10 and collected["attached"] == 9
    assert Collector(client, replay, repo=repo).collect_once()["new_alerts"] == 0

    worker = Worker(client, RuleBasedLLM(), replay)
    results = []
    assert worker.run_until_empty(on_done=results.append) == 10
    assert repo.claim_next_case() is None

    by_case = {r["case_id"]: r for r in results}
    assert sum(r["injection_detected"] for r in results) == 1
    assert all(
        r["verdict"] != "false_positive" for r in results if r["severity"] == "critical"
    )

    audit = repo.list_audit(limit=500)
    kinds = [a["event_type"] for a in audit]
    assert kinds.count("verdict") == 10
    assert "injection_detected" in kinds

    stats = repo.aggregate_stats()
    assert repo.count_alerts() == 19
    assert stats["by_status"] == {"done": 10}
    assert sum(stats["by_severity"].values()) == 10

    scored, skipped = evaluate_persisted(client, verbose=False)
    metrics = metrics_dict(scored, skipped)
    assert metrics["evaluated"] == 7 and not metrics["skipped"]
    assert metrics["grave_errors"] == 0
    assert len(by_case) == 10
