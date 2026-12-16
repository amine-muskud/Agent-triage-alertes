from __future__ import annotations

import sys

from dotenv import load_dotenv

from app.analysis.agent import InvestigationStep, SOCAgent
from app.analysis.prompts import prompt_fingerprint
from app.analysis.security import scan_alert_for_injection
from app.api import runtime
from app.core.bootstrap import init_registry, registry
from app.ingestion.collector import Collector
from app.storage.repository import AlertRepository
from app.worker.worker import build_tools

load_dotenv()

R, B, D = "\033[0m", "\033[1m", "\033[2m"
RED, ORA, YEL, BLU, GRN, CYA = (
    "\033[91m",
    "\033[93m",
    "\033[33m",
    "\033[94m",
    "\033[92m",
    "\033[96m",
)
SEV_COLOR = {"critical": RED, "high": ORA, "medium": YEL, "low": BLU}
SEV_LABEL = {
    "critical": "CRITIQUE",
    "high": "ÉLEVÉ",
    "medium": "MOYEN",
    "low": "FAIBLE",
}
VERDICT_FR = {
    "true_positive": f"{RED}MENACE CONFIRMÉE{R}",
    "false_positive": f"{GRN}FAUX POSITIF{R}",
    "needs_investigation": f"{ORA}À INVESTIGUER (escalade humaine){R}",
}
LINE = "─" * 78


def clean(s):
    return s.replace(" [Duplicate]", "").strip()


model = sys.argv[1] if len(sys.argv) > 1 else runtime.default_model()

init_registry()
client = registry.get("client-lab-01")
repo = AlertRepository(client)

repo.ensure_schema()
siem = runtime.get_siem(client)
cases = repo.list_cases()
if not cases:
    passe = Collector(client, siem).collect_once()
    print(
        f"{D}Collecte initiale : {passe['new_alerts']} alertes → {passe['new_cases']} cas{R}"
    )
    cases = repo.list_cases()
if not cases:
    print("Aucun cas en base : le SIEM n'a renvoyé aucune alerte.")
    sys.exit(0)

rank = {"critical": 3, "high": 2, "medium": 1, "low": 0}
cases.sort(key=lambda c: rank.get(c["severity"], 0), reverse=True)

print(f"\n{B}╔{'═' * 76}╗{R}")
print(f"{B}║  AI ALERT TRIAGE — agent IA (copilote, l'analyste tranche){' ' * 18}║{R}")
print(f"{B}╚{'═' * 76}╝{R}\n")
print(f"{D}File de triage — {len(cases)} cas{R}\n")
print(f"  {D}#   SÉVÉRITÉ   RÈGLE DÉCLENCHÉE{' ' * 32}OCCUR.  STATUT{R}")
for i, c in enumerate(cases, 1):
    col = SEV_COLOR.get(c["severity"], "")
    occ = f"×{c['occurrence_count']}" if c["occurrence_count"] > 1 else "—"
    st = "analysé" if c["status"] == "done" else "en attente"
    print(
        f"  {i:<3} {col}{SEV_LABEL.get(c['severity'], ''):<10}{R} "
        f"{clean(c['rule_name'])[:44]:<44} {occ:>6}  {D}{st}{R}"
    )

try:
    choix = int(input(f"\n{B}➜ Quel cas analyser ? (numéro) : {R}"))
    case = cases[choix - 1]
except (ValueError, IndexError):
    print("Choix invalide.")
    sys.exit(1)

case_id = case["id"]
alerts = repo.get_case_alerts(case_id)

print(f"\n{LINE}")
col = SEV_COLOR.get(case["severity"], "")
print(
    f"{B}CAS #{case_id}{R} — {col}{SEV_LABEL.get(case['severity'], '')}{R} — {clean(case['rule_name'])}"
)
print(
    f"{D}{case['occurrence_count']} alerte(s) regroupée(s) par l'étage de déduplication{R}"
)
print(LINE)

signals = []
for a in alerts:
    signals.extend(scan_alert_for_injection(a))
if signals:
    print(f"\n{RED}{B}⚠ TENTATIVE DE MANIPULATION DÉTECTÉE dans les données{R}")
    for s in signals[:3]:
        print(f"  {RED}• {s}{R}")
    print(
        f"{D}  → l'agent est prévenu : il ne doit pas obéir, et doit le traiter"
        f" comme un indice de malveillance.{R}"
    )

llm = runtime.get_llm(model)

embedder = runtime.get_embedder()

agent = SOCAgent(
    llm, build_tools(siem), client_id=client.client_id, repo=repo, embedder=embedder
)

print(f"\n{B}ENQUÊTE EN COURS{R} {D}(modèle : {model}){R}")
print(LINE)


def show(step: InvestigationStep):
    print(f"\n{B}{CYA}▸ Étape {step.n}{R}")
    print(f"  {B}Raisonnement :{R} {step.thought}")
    if step.action == "tool":
        print(f"  {B}Action       :{R} {CYA}{step.tool}{R}{D}({step.params}){R}")
        obs = (step.observation or "")[:600]
        print(f"  {B}Observation  :{R} {D}{obs}{R}")
    if step.open_questions:
        print(f"  {B}Reste à élucider :{R} {D}{'; '.join(step.open_questions)}{R}")


verdict = agent.investigate(case, alerts, on_step=show)

print(f"\n{LINE}")
print(f"{B}RAPPORT D'ENQUÊTE — CAS #{case_id}{R}")
print(LINE)
print(f"\n  {B}VERDICT{R}        : {VERDICT_FR.get(verdict.verdict, verdict.verdict)}")
print(f"  {B}Confiance{R}      : {verdict.confidence:.0%}")
sc = SEV_COLOR.get(verdict.severity, "")
print(
    f"  {B}Gravité évaluée{R}: {sc}{SEV_LABEL.get(verdict.severity, verdict.severity)}{R}"
)
print(f"  {B}Techniques MITRE{R}: {', '.join(verdict.mitre) if verdict.mitre else '—'}")

print(f"\n  {B}POURQUOI{R}")
for line in [
    verdict.rationale[i : i + 72] for i in range(0, len(verdict.rationale), 72)
]:
    print(f"    {line}")

if getattr(verdict, "security_override", None):
    print(f"\n  {RED}{B}⛔ GARDE-FOU DÉTERMINISTE DÉCLENCHÉ{R}")
    print(f"    {RED}{verdict.security_override}{R}")
    print(f"    {D}→ Le LLM propose, la règle codée dispose : sur un cas grave,")
    print(f"      l'IA n'a pas le droit de classer seule « rien à voir ».{R}")

if getattr(verdict, "output_anomalies", None):
    print(f"\n  {ORA}Anomalies de sortie corrigées :{R} {verdict.output_anomalies}")

print(f"\n  {B}ACTIONS RECOMMANDÉES{R}")
for r in verdict.recommendations or ["—"]:
    print(f"    • {r}")

print(f"\n  {B}CE QUI SE PASSE ENSUITE{R}")
if verdict.verdict == "needs_investigation":
    print("    → Escalade vers un analyste humain pour décision finale.")
elif verdict.verdict == "true_positive":
    print(
        "    → Incident à ouvrir ; confinement recommandé, validation humaine requise."
    )
else:
    print("    → Cas clôturé comme bénin, soumis à revue humaine par échantillonnage.")
print("    → Le verdict est tracé dans le journal d'audit inaltérable (append-only),")
print("      avec le modèle et la version du prompt qui l'ont produit.")
print("    → L'analyste peut confirmer ou CORRIGER : sa décision devient un")
print("      précédent de confiance pour les futurs cas similaires (RAG).")

print(
    f"\n{D}  [{len(verdict.steps)} étapes · {verdict.total_tokens} tokens · "
    f"arrêt : {verdict.stopped_reason} · modèle : {verdict.model}]{R}"
)

vid = repo.save_verdict(case_id, verdict)
repo.mark_case_done(case_id)
fp = prompt_fingerprint()
if signals:
    repo.append_audit(
        event_type="injection_detected",
        actor="system",
        case_id=case_id,
        detail={"signals": signals[:10]},
    )
if getattr(verdict, "security_override", None):
    repo.append_audit(
        event_type="security_override",
        actor="system",
        case_id=case_id,
        detail={"reason": verdict.security_override},
    )
repo.append_audit(
    event_type="verdict",
    actor="ai",
    case_id=case_id,
    model=verdict.model,
    prompt_version=fp["version"],
    prompt_hash=fp["hash"],
    detail={"verdict": verdict.verdict, "verdict_id": vid},
)

print(
    f"\n{GRN}✓{R} Verdict persisté (id={vid}) · audit tracé · prompt {fp['version']}/{fp['hash']}"
)
print(f"{LINE}\n")
