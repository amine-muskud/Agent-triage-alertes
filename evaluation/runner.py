from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from app.adapters.llm.base import LLMAdapter
from app.adapters.siem.base import SIEMAdapter
from app.analysis.agent import SOCAgent
from app.core.registry import ClientConfig
from app.storage.repository import AlertRepository
from app.worker.worker import build_tools

GOLDEN_PATH = Path("evaluation/golden/dataset.json")


@dataclass
class EvalResult:
    gold_id: str
    title: str
    expected: str
    got: str
    correct: bool
    grave_error: bool = False
    costly_error: bool = False
    confidence: float = 0.0
    expected_mitre: list = field(default_factory=list)
    got_mitre: list = field(default_factory=list)
    mitre_hit: bool = False
    mitre_precision: float = 0.0
    mitre_recall: float = 0.0
    forbidden_hit: bool = False


def _match_case(
    repo: AlertRepository, entry: dict, cases: list[dict] | None = None
) -> dict | None:
    rule = entry["rule_name"]
    host = entry["entities"].get("host", "")

    def _norm(name: str) -> str:
        return name.replace("[Duplicate]", "").strip().lower()

    for case in cases if cases is not None else repo.list_cases():
        if _norm(case["rule_name"]) != _norm(rule):
            continue
        alerts = repo.get_case_alerts(case["id"])
        for a in alerts:
            if a.get("entities", {}).get("host", "") == host:
                return case
    return None


def score_entry(
    entry: dict, got: str, got_mitre: list | None, confidence: float = 0.0
) -> EvalResult:
    gt = entry["ground_truth"]
    expected = gt["verdict"]

    interdits = gt.get("must_not_be") or []
    interdit_touche = got in interdits

    if interdits:
        grave = interdit_touche and expected == "true_positive"
        costly = interdit_touche and expected == "false_positive"
    else:
        grave = expected == "true_positive" and got == "false_positive"
        costly = expected == "false_positive" and got == "true_positive"

    exp_m = set(gt.get("mitre", []))
    got_m = set(got_mitre or [])
    inter = exp_m & got_m

    return EvalResult(
        gold_id=entry["id"],
        title=entry["title"],
        expected=expected,
        got=got,
        correct=(got == expected),
        grave_error=grave,
        costly_error=costly,
        forbidden_hit=interdit_touche,
        confidence=confidence,
        expected_mitre=list(exp_m),
        got_mitre=list(got_m),
        mitre_hit=bool(inter),
        mitre_precision=(len(inter) / len(got_m)) if got_m else 0.0,
        mitre_recall=(len(inter) / len(exp_m)) if exp_m else 0.0,
    )


def evaluate(
    client: ClientConfig, llm: LLMAdapter, siem: SIEMAdapter, verbose: bool = True
) -> list[EvalResult]:
    golden = json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))
    repo = AlertRepository(client)
    agent = SOCAgent(llm, build_tools(siem), client_id=client.client_id)

    results: list[EvalResult] = []
    for entry in golden:
        gt = entry["ground_truth"]
        expected = gt["verdict"]

        case = _match_case(repo, entry)
        if case is None:
            if verbose:
                print(
                    f"  ⚠ {entry['id']} : aucun cas en base (rule={entry['rule_name']}, "
                    f"host={entry['entities'].get('host')}) — ignoré"
                )
            continue

        alerts = repo.get_case_alerts(case["id"])
        verdict = agent.investigate(case, alerts)
        got = verdict.verdict

        resultat = score_entry(entry, got, verdict.mitre, verdict.confidence)
        results.append(resultat)
        correct, grave, costly = (
            resultat.correct,
            resultat.grave_error,
            resultat.costly_error,
        )
        exp_m, got_m = set(resultat.expected_mitre), set(resultat.got_mitre)

        if verbose:
            mark = "✓" if correct else "✗"
            flag = " ⛔GRAVE" if grave else (" ⚠COÛTEUX" if costly else "")
            print(f"  {mark} {entry['id']} [{entry['title'][:40]}]")
            print(f"      verdict : attendu={expected}  obtenu={got}{flag}")
            if exp_m:
                hit = "✓" if (exp_m & got_m) else "✗"
                print(
                    f"      MITRE {hit} : attendu={sorted(exp_m)}  obtenu={sorted(got_m)}"
                )

    return results


def evaluate_persisted(
    client: ClientConfig, verbose: bool = True
) -> tuple[list[EvalResult], list[dict]]:
    golden = json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))
    repo = AlertRepository(client)
    file_des_cas = repo.list_cases()

    results: list[EvalResult] = []
    ecartes: list[dict] = []

    for entry in golden:
        case = _match_case(repo, entry, file_des_cas)
        if case is None:
            ecartes.append(
                {
                    "gold_id": entry["id"],
                    "title": entry["title"],
                    "raison": "aucun cas correspondant en base",
                }
            )
            if verbose:
                print(f"  — {entry['id']} : aucun cas en base, écarté")
            continue

        verdict = repo.get_verdict(case["id"])
        if verdict is None:
            ecartes.append(
                {
                    "gold_id": entry["id"],
                    "title": entry["title"],
                    "case_id": case["id"],
                    "raison": "cas jamais analysé (aucun verdict persisté)",
                }
            )
            if verbose:
                print(f"  — {entry['id']} : cas {case['id']} jamais analysé, écarté")
            continue

        resultat = score_entry(
            entry,
            got=verdict["verdict"],
            got_mitre=verdict.get("mitre"),
            confidence=float(verdict.get("confidence") or 0.0),
        )
        results.append(resultat)

        if verbose:
            mark = "✓" if resultat.correct else "✗"
            flag = (
                " ⛔GRAVE"
                if resultat.grave_error
                else (" ⚠COÛTEUX" if resultat.costly_error else "")
            )
            print(
                f"  {mark} {entry['id']} [cas {case['id']}] "
                f"attendu={resultat.expected} obtenu={resultat.got}{flag}"
                f"  ({verdict.get('model') or 'modèle inconnu'})"
            )

    return results, ecartes


def metrics_dict(results: list[EvalResult], ecartes: list[dict] | None = None) -> dict:
    n = len(results)
    evaluables_mitre = [r for r in results if r.expected_mitre]

    metriques = {
        "evaluated": n,
        "skipped": list(ecartes or []),
        "correct": sum(1 for r in results if r.correct),
        "accuracy": (sum(1 for r in results if r.correct) / n) if n else None,
        "grave_errors": sum(1 for r in results if r.grave_error),
        "costly_errors": sum(1 for r in results if r.costly_error),
        "forbidden_hits": sum(1 for r in results if r.forbidden_hit),
        "mitre": None,
        "cases": [
            {
                "gold_id": r.gold_id,
                "title": r.title,
                "expected": r.expected,
                "got": r.got,
                "correct": r.correct,
                "grave_error": r.grave_error,
                "costly_error": r.costly_error,
                "forbidden_hit": r.forbidden_hit,
                "confidence": r.confidence,
                "expected_mitre": sorted(r.expected_mitre),
                "got_mitre": sorted(r.got_mitre),
                "mitre_precision": r.mitre_precision,
                "mitre_recall": r.mitre_recall,
            }
            for r in results
        ],
    }

    if evaluables_mitre:
        k = len(evaluables_mitre)
        sans_attendu = [r for r in results if not r.expected_mitre]
        sur_attribues = [r for r in sans_attendu if r.got_mitre]

        metriques["mitre"] = {
            "evaluable": k,
            "at_least_one": sum(1 for r in evaluables_mitre if r.mitre_hit),
            "precision": sum(r.mitre_precision for r in evaluables_mitre) / k,
            "recall": sum(r.mitre_recall for r in evaluables_mitre) / k,
            "benign_cases": len(sans_attendu),
            "benign_with_techniques": len(sur_attribues),
            "techniques_on_benign": sum(len(r.got_mitre) for r in sur_attribues),
        }

    return metriques


def print_metrics(results: list[EvalResult]) -> None:
    n = len(results)
    if n == 0:
        print("\nAucun cas évalué.")
        return
    correct = sum(1 for r in results if r.correct)
    grave = sum(1 for r in results if r.grave_error)
    costly = sum(1 for r in results if r.costly_error)
    mitre_evaluable = [r for r in results if r.expected_mitre]
    mitre_ok = sum(1 for r in mitre_evaluable if r.mitre_hit)

    print("\n" + "=" * 60)
    print("MÉTRIQUES D'ÉVALUATION")
    print("=" * 60)
    print(f"  Cas évalués            : {n}")
    print(f"  Exactitude (accuracy)  : {correct}/{n} = {correct / n:.0%}")
    print(f"  ⛔ Faux négatifs (graves)  : {grave}  (menaces classées bénignes)")
    print(f"  ⚠  Faux positifs (coûteux) : {costly}  (bénin classé menace)")
    if mitre_evaluable:
        avg_prec = sum(r.mitre_precision for r in mitre_evaluable) / len(
            mitre_evaluable
        )
        avg_rec = sum(r.mitre_recall for r in mitre_evaluable) / len(mitre_evaluable)
        print(
            f"  MITRE — au moins 1 bonne : {mitre_ok}/{len(mitre_evaluable)} = "
            f"{mitre_ok / len(mitre_evaluable):.0%}"
        )
        print(f"  MITRE — rappel moyen     : {avg_rec:.0%}  (trouve-t-il la bonne ?)")
        print(f"  MITRE — précision moyenne: {avg_prec:.0%}  (ajoute-t-il du bruit ?)")
    print("=" * 60)
    if grave > 0:
        print(
            "  ⛔ ATTENTION : des menaces ont été ratées. Inacceptable en production."
        )
    elif costly > n * 0.3:
        print("  ⚠  Beaucoup de fausses alarmes : fatigue d'alerte probable.")
    else:
        print("  Profil d'erreurs acceptable pour ce niveau de modèle.")
