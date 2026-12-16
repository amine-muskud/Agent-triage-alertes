from __future__ import annotations

import time
from typing import Callable

from app.adapters.llm.base import LLMAdapter
from app.adapters.siem.base import SIEMAdapter
from app.analysis.agent import InvestigationStep, SOCAgent
from app.analysis.tools.base import ToolRegistry
from app.analysis.tools.siem_tools import CorrelateByEntityTool, QueryEntityHistoryTool
from app.core.registry import ClientConfig
from app.storage.repository import AlertRepository


def build_tools(siem: SIEMAdapter) -> ToolRegistry:
    from app.analysis.tools.siem_tools import (
        InspectRawEventsTool,
    )

    tools = ToolRegistry()
    tools.register(QueryEntityHistoryTool(siem))
    tools.register(CorrelateByEntityTool(siem))
    tools.register(InspectRawEventsTool(siem))
    return tools


class Worker:
    def __init__(
        self, client: ClientConfig, llm: LLMAdapter, siem: SIEMAdapter, embedder=None
    ) -> None:
        self._client = client
        self._repo = AlertRepository(client)
        self._agent = SOCAgent(
            llm,
            build_tools(siem),
            client_id=client.client_id,
            repo=self._repo,
            embedder=embedder,
        )
        self._embedder = embedder

    def process_one(
        self,
        on_step: Callable[[int, InvestigationStep], None] | None = None,
        on_case_start: Callable[[int, dict], None] | None = None,
        case_id: int | None = None,
    ) -> dict | None:
        case = (
            self._repo.claim_case(case_id)
            if case_id is not None
            else self._repo.claim_next_case()
        )
        if case is None:
            return None

        case_id = case["id"]
        if on_case_start:
            on_case_start(case_id, case)
        alerts = self._repo.get_case_alerts(case_id)

        from app.analysis.security import scan_alert_for_injection

        injection_signals = []
        for a in alerts:
            injection_signals.extend(scan_alert_for_injection(a))

        step_cb = (lambda s: on_step(case_id, s)) if on_step else None
        verdict = self._agent.investigate(case, alerts, on_step=step_cb)

        vid = self._repo.save_verdict(case_id, verdict)
        self._repo.mark_case_done(case_id)

        from app.analysis.prompts import prompt_fingerprint

        fp = prompt_fingerprint()

        if injection_signals:
            self._repo.append_audit(
                event_type="injection_detected",
                actor="system",
                case_id=case_id,
                detail={"signals": injection_signals[:10]},
            )

        override = getattr(verdict, "security_override", None)
        if override:
            self._repo.append_audit(
                event_type="security_override",
                actor="system",
                case_id=case_id,
                detail={"reason": override, "final_verdict": verdict.verdict},
            )
        anomalies = getattr(verdict, "output_anomalies", None)
        if anomalies:
            self._repo.append_audit(
                event_type="output_anomaly",
                actor="system",
                case_id=case_id,
                detail={"anomalies": anomalies},
            )

        self._repo.append_audit(
            event_type="verdict",
            actor="ai",
            case_id=case_id,
            model=verdict.model,
            prompt_version=fp["version"],
            prompt_hash=fp["hash"],
            detail={
                "verdict": verdict.verdict,
                "confidence": verdict.confidence,
                "severity": verdict.severity,
                "verdict_id": vid,
                "stopped_reason": verdict.stopped_reason,
            },
        )
        if self._embedder is not None and not injection_signals:
            try:
                from app.analysis.enrich import build_case_summary

                summary = build_case_summary(case, alerts, verdict)
                vec = self._embedder.embed(summary)
                self._repo.store_case_memory(
                    summary=summary,
                    embedding=vec,
                    case_id=case_id,
                    verdict=verdict.verdict,
                    severity=verdict.severity,
                    mitre=verdict.mitre,
                    rationale=verdict.rationale,
                    validated_by_human=False,
                )
            except Exception as e:
                print(f"  [warn] mémorisation RAG échouée (non bloquant) : {e}")
        return {
            "case_id": case_id,
            "verdict_id": vid,
            "verdict": verdict.verdict,
            "severity": verdict.severity,
            "confidence": verdict.confidence,
            "steps": len(verdict.steps),
            "tokens": verdict.total_tokens,
            "injection_detected": bool(injection_signals),
            "security_override": bool(override),
            "output_anomalies": bool(anomalies),
        }

    def run_until_empty(
        self,
        on_step: Callable[[int, InvestigationStep], None] | None = None,
        on_done: Callable[[dict], None] | None = None,
    ) -> int:
        n = 0
        while True:
            result = self.process_one(on_step=on_step)
            if result is None:
                break
            n += 1
            if on_done:
                on_done(result)
        return n

    def run_forever(self, poll_interval: int = 10, on_done=None) -> None:
        while True:
            processed = self.run_until_empty(on_done=on_done)
            if processed == 0:
                time.sleep(poll_interval)
