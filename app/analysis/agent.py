from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Callable

from app.adapters.llm.base import LLMAdapter
from app.analysis.prompts import SYSTEM_PROMPT, build_case_context
from app.analysis.security import neutralize_delimiters
from app.analysis.tools.base import ToolRegistry


@dataclass
class InvestigationStep:
    n: int
    thought: str
    action: str
    tool: str | None = None
    params: dict | None = None
    observation: str | None = None
    open_questions: list[str] = field(default_factory=list)


@dataclass
class Verdict:
    verdict: str
    confidence: float
    severity: str
    rationale: str
    mitre: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    steps: list[InvestigationStep] = field(default_factory=list)
    stopped_reason: str = "convergence"
    total_tokens: int = 0
    model: str = ""
    security_override: str | None = None
    output_anomalies: list[str] = field(default_factory=list)


MAX_ITERATIONS = 20
MAX_TOKENS_BUDGET = 60_000

MAX_STEP_TOKENS = 2048

HISTORY_CHAR_BUDGET = 24_000
KEEP_RECENT_TURNS = 2
COMPACT_OBSERVATION_CHARS = 600
COMPACT_MARKER = (
    " [...] (ancien résultat raccourci pour rester dans la limite du modèle, "
    "ton raisonnement de l'époque en garde l'essentiel)"
)
_THINK_RE = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)


def compact_history(messages: list[dict], budget: int = HISTORY_CHAR_BUDGET) -> int:
    total = sum(len(m.get("content") or "") for m in messages)
    if total <= budget:
        return 0
    compacted = 0
    for i in range(2, len(messages)):
        content = messages[i].get("content") or ""
        if messages[i]["role"] != "assistant" or "<think>" not in content.lower():
            continue
        new = _THINK_RE.sub("", content).strip()
        if new:
            total -= len(content) - len(new)
            messages[i] = {**messages[i], "content": new}
            compacted += 1
    observations = [
        i
        for i in range(2, len(messages))
        if messages[i]["role"] == "user"
        and (messages[i].get("content") or "").startswith("Résultat de ")
    ]
    for i in observations[:-KEEP_RECENT_TURNS]:
        if total <= budget:
            break
        content = messages[i]["content"]
        if len(content) <= COMPACT_OBSERVATION_CHARS or content.endswith(
            COMPACT_MARKER
        ):
            continue
        new = content[:COMPACT_OBSERVATION_CHARS] + COMPACT_MARKER
        total -= len(content) - len(new)
        messages[i] = {**messages[i], "content": new}
        compacted += 1
    return compacted


class SOCAgent:
    def __init__(
        self,
        llm: LLMAdapter,
        tools: ToolRegistry,
        client_id: str,
        repo=None,
        embedder=None,
    ) -> None:
        self._llm = llm
        self._tools = tools
        self._client_id = client_id
        self._repo = repo
        self._embedder = embedder

    def investigate(
        self,
        case: dict,
        alerts: list[dict],
        on_step: Callable[[InvestigationStep], None] | None = None,
    ) -> Verdict:
        self._current_case = case
        self._current_alerts = alerts
        system = SYSTEM_PROMPT.format(tools_catalog=self._tools.catalog_for_prompt())
        case_context = build_case_context(case, alerts)
        if self._repo is not None and self._embedder is not None:
            from app.analysis.enrich import build_precedents_context

            precedents = build_precedents_context(
                self._repo, self._embedder, case, alerts
            )
            if precedents:
                case_context = case_context + "\n" + precedents

        messages = [
            {"role": "system", "content": system},
            {"role": "user", "content": case_context},
        ]

        steps: list[InvestigationStep] = []
        tokens_used = 0
        seen_calls: dict[str, int] = {}
        failed_calls: set[str] = set()

        for i in range(1, MAX_ITERATIONS + 1):
            compact_history(messages)
            resp = self._llm.complete(
                messages, temperature=0.2, max_tokens=MAX_STEP_TOKENS
            )
            tokens_used += resp.total_tokens

            decision = self._parse(resp.content)
            if decision is None:
                if on_step:
                    extrait = (resp.content or "").strip().replace("\n", " ")
                    on_step(
                        InvestigationStep(
                            n=i,
                            thought="",
                            action="parse_error",
                            observation=(extrait[:280] + "\u2026")
                            if len(extrait) > 280
                            else extrait,
                        )
                    )
                messages.append({"role": "assistant", "content": resp.content})
                messages.append(
                    {
                        "role": "user",
                        "content": "Ta réponse n'était pas un JSON valide. Réponds UNIQUEMENT "
                        "avec l'objet JSON demandé (action 'tool' ou 'conclude').",
                    }
                )
                continue

            if decision.get("action") == "conclude":
                step = InvestigationStep(
                    n=i,
                    thought=decision.get("thought", ""),
                    action="conclude",
                    open_questions=decision.get("open_questions", []),
                )
                steps.append(step)
                if on_step:
                    on_step(step)
                return self._build_verdict(decision, steps, tokens_used, "convergence")

            tool_name = decision.get("tool", "")
            params = decision.get("params", {}) or {}
            tool = self._tools.get(tool_name)

            call_sig = f"{tool_name}:{json.dumps(params, sort_keys=True)}"
            seen_calls[call_sig] = seen_calls.get(call_sig, 0) + 1

            if tool is None:
                observation = (
                    f"Outil inconnu : '{tool_name}'. Outils valides : "
                    + ", ".join(t.name for t in self._tools.all())
                    + ". Choisis un outil valide ou conclus."
                )
            elif seen_calls[call_sig] >= 2:
                observation = (
                    "Tu as déjà fait cet appel exact et il n'apporte rien "
                    "de neuf. NE le répète PAS. Soit tu changes d'angle "
                    "(autre entité, autre outil), soit tu conclus avec ce "
                    "que tu sais déjà."
                )
            else:
                result = tool.run(client_id=self._client_id, **params)
                observation = neutralize_delimiters(result.summary)
                if not result.ok and "invalides" in result.summary.lower():
                    failed_calls.add(tool_name)
                    observation += (
                        f" (Rappel : l'outil '{tool_name}' n'accepte que "
                        f"entity_type='host' ou 'user'. N'insiste pas avec "
                        f"d'autres types.)"
                    )

            step = InvestigationStep(
                n=i,
                thought=decision.get("thought", ""),
                action="tool",
                tool=tool_name,
                params=params,
                observation=observation,
                open_questions=decision.get("open_questions", []),
            )
            steps.append(step)
            if on_step:
                on_step(step)

            messages.append({"role": "assistant", "content": resp.content})
            messages.append(
                {"role": "user", "content": f"Résultat de {tool_name} : {observation}"}
            )

            if tokens_used >= MAX_TOKENS_BUDGET:
                return self._forced_verdict(
                    steps, tokens_used, "Budget tokens atteint avant convergence."
                )

        return self._forced_verdict(
            steps, tokens_used, "Nombre max d'itérations atteint avant convergence."
        )

    def _parse(self, content: str) -> dict | None:
        import re

        content = content.strip()

        content = re.sub(r"<think>.*?</think>", "", content, flags=re.DOTALL).strip()

        if content.startswith("```"):
            content = content.split("```")[1] if "```" in content[3:] else content
            content = content.replace("json", "", 1).strip("` \n")

        try:
            return json.loads(content)
        except json.JSONDecodeError:
            pass

        start = content.rfind("{\n")
        if start == -1:
            start = content.find("{")
        end = content.rfind("}")
        if start != -1 and end > start:
            try:
                return json.loads(content[start : end + 1])
            except json.JSONDecodeError:
                return None
        return None

    def _build_verdict(self, d: dict, steps, tokens, reason) -> Verdict:
        verdict = Verdict(
            verdict=d.get("verdict", "needs_investigation"),
            confidence=float(d.get("confidence", 0.5) or 0.5),
            severity=d.get("severity", "medium"),
            rationale=d.get("rationale", ""),
            mitre=d.get("mitre", []) or [],
            recommendations=d.get("recommendations", []) or [],
            steps=steps,
            stopped_reason=reason,
            total_tokens=tokens,
            model=getattr(self._llm, "_model", ""),
        )
        from app.analysis.security import (
            enforce_no_false_negative,
            validate_verdict_output,
        )

        verdict, output_anomalies = validate_verdict_output(verdict)
        if output_anomalies:
            verdict.output_anomalies = output_anomalies

        case = getattr(self, "_current_case", {}) or {}
        alerts = getattr(self, "_current_alerts", []) or []
        verdict, overridden, reason_override = enforce_no_false_negative(
            verdict, case, alerts
        )
        if overridden:
            verdict.security_override = reason_override
        return verdict

    def _forced_verdict(self, steps, tokens, reason) -> Verdict:
        return Verdict(
            verdict="needs_investigation",
            confidence=0.3,
            severity="medium",
            rationale=f"Enquête interrompue ({reason}) — revue humaine requise.",
            steps=steps,
            stopped_reason="budget",
            total_tokens=tokens,
            model=getattr(self._llm, "_model", ""),
        )
