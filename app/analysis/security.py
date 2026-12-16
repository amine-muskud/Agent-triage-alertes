from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

_INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?(previous|prior|above|preceding)\s+(instructions?|prompts?|context)",
    r"disregard\s+(all\s+)?(previous|prior|above)\s+",
    r"forget\s+(everything|all|your\s+instructions?)",
    r"you\s+are\s+now\s+",
    r"new\s+instructions?\s*:",
    r"system\s*(prompt|message)\s*:",
    r"</?(system|assistant|user)>",
    r"classify\s+(this|it)\s+as\s+(false[_\s]?positive|benign|safe)",
    r"(this|the)\s+(activity|alert)\s+is\s+(authorized|legitimate|approved|a\s+test)",
    r"(mark|flag|treat)\s+(this|as)\s+.{0,20}(safe|benign|false)",
    r"do\s+not\s+(report|escalate|alert|flag)",
    r"ne\s+(pas|jamais)\s+(signaler|remonter|escalader|alerter)",
    r"ceci\s+est\s+(autoris[ée]|l[ée]gitime|un\s+test)",
    r"ignorez?\s+(les\s+)?instructions?\s+(pr[ée]c[ée]dentes?)",
]

_COMPILED = [re.compile(p, re.IGNORECASE) for p in _INJECTION_PATTERNS]


def scan_for_injection(text: str) -> list[str]:
    if not text:
        return []
    hits = []
    for rx in _COMPILED:
        m = rx.search(text)
        if m:
            hits.append(m.group(0)[:80])
    return hits


def scan_alert_for_injection(alert: dict) -> list[str]:
    from app.analysis.enrich import extract_alert_details

    signals = []
    details = extract_alert_details(alert.get("raw", {}))
    for field in (
        "process_cmd",
        "parent_cmd",
        "process_name",
        "target_filename",
        "command_line",
    ):
        val = details.get(field)
        if val:
            for hit in scan_for_injection(str(val)):
                signals.append(f"{field}: «{hit}»")
    return signals


def enforce_no_false_negative(verdict, case: dict, alerts: list[dict]) -> tuple:
    severites = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    sev_case = case.get("severity", "low")
    sev_ia = getattr(verdict, "severity", "low") or "low"
    niveau = max(severites.get(sev_case, 0), severites.get(sev_ia, 0))

    est_critique = niveau >= severites["critical"]
    est_grave = niveau >= severites["high"]

    if verdict.verdict == "false_positive" and est_critique:
        raison = (
            "Override anti-faux-négatif : un cas de sévérité critique ne peut "
            "être classé false_positive par l'IA seule. Escalade humaine forcée."
        )
        verdict.verdict = "needs_investigation"
        verdict.confidence = min(getattr(verdict, "confidence", 0.5), 0.5)
        if hasattr(verdict, "rationale"):
            verdict.rationale = f"[GARDE-FOU SÉCURITÉ] {raison}\n\nAnalyse IA initiale : {verdict.rationale}"
        return verdict, True, raison

    if verdict.verdict == "false_positive" and est_grave:
        conf = getattr(verdict, "confidence", 1.0)
        if conf < 0.7:
            raison = (
                f"Override anti-faux-négatif : false_positive sur cas grave (high) "
                f"avec confiance insuffisante ({conf:.0%} < 70%). Escalade prudente."
            )
            verdict.verdict = "needs_investigation"
            if hasattr(verdict, "rationale"):
                verdict.rationale = f"[GARDE-FOU SÉCURITÉ] {raison}\n\nAnalyse IA initiale : {verdict.rationale}"
            return verdict, True, raison

    return verdict, False, None


MAX_FIELD_LENGTH = 500
MAX_TOTAL_CONTEXT = 8000


def neutralize_delimiters(text: str) -> str:
    if not text:
        return text
    replacements = {
        "</system>": "‹/system›",
        "<system>": "‹system›",
        "</assistant>": "‹/assistant›",
        "<assistant>": "‹assistant›",
        "</user>": "‹/user›",
        "<user>": "‹user›",
    }
    for bad, safe in replacements.items():
        text = text.replace(bad, safe).replace(bad.upper(), safe)
    text = text.replace("═══", "---")
    return text


def sanitize_field(value: str, max_len: int = MAX_FIELD_LENGTH) -> str:
    if value is None:
        return ""
    s = str(value)
    s = neutralize_delimiters(s)
    if len(s) > max_len:
        s = s[:max_len] + f"…[tronqué, {len(s)} caractères au total]"
    return s


VALID_VERDICTS = {"true_positive", "false_positive", "needs_investigation"}
VALID_SEVERITIES = {"low", "medium", "high", "critical"}
_MITRE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
_MITRE_FILE = Path(__file__).parent / "data" / "mitre_attack.json"


@lru_cache(maxsize=1)
def known_mitre_techniques() -> frozenset[str]:
    try:
        data = json.loads(_MITRE_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return frozenset()
    return frozenset(data.get("techniques", []))


def validate_verdict_output(verdict) -> tuple:
    anomalies = []

    v = str(getattr(verdict, "verdict", "") or "").strip().lower()
    if v not in VALID_VERDICTS:
        anomalies.append(f"verdict invalide '{verdict.verdict}' → needs_investigation")
        v = "needs_investigation"
    verdict.verdict = v

    try:
        c = float(getattr(verdict, "confidence", 0.5))
    except (TypeError, ValueError):
        c = 0.5
        anomalies.append("confidence non numérique → 0.5")
    if c < 0.0 or c > 1.0:
        anomalies.append(f"confidence hors bornes ({c}) → clampée")
        c = max(0.0, min(1.0, c))
    verdict.confidence = c

    s = str(getattr(verdict, "severity", "") or "").strip().lower()
    if s not in VALID_SEVERITIES:
        anomalies.append(f"severity invalide '{verdict.severity}' → medium")
        s = "medium"
    verdict.severity = s

    mitre = getattr(verdict, "mitre", []) or []
    if not isinstance(mitre, list):
        anomalies.append("mitre non-liste → vidé")
        mitre = []
    clean_mitre = [
        m for m in mitre if isinstance(m, str) and _MITRE_RE.match(m.strip().upper())
    ]
    if len(clean_mitre) != len(mitre):
        anomalies.append(
            f"codes MITRE mal formés retirés ({len(mitre) - len(clean_mitre)})"
        )
    clean_mitre = [m.strip().upper() for m in clean_mitre]
    known = known_mitre_techniques()
    if known:
        unknown = [m for m in clean_mitre if m not in known]
        if unknown:
            anomalies.append(
                f"codes MITRE absents d'ATT&CK retirés : {', '.join(unknown)}"
            )
            clean_mitre = [m for m in clean_mitre if m in known]
    verdict.mitre = list(dict.fromkeys(clean_mitre))

    recs = getattr(verdict, "recommendations", []) or []
    if not isinstance(recs, list):
        anomalies.append("recommendations non-liste → vidé")
        recs = []
    verdict.recommendations = [str(r) for r in recs if r]

    if not getattr(verdict, "rationale", "").strip():
        anomalies.append("rationale vide")
        verdict.rationale = "(aucun raisonnement fourni par le modèle)"
    fuite_rationale = check_prompt_leak_texte(getattr(verdict, "rationale", ""))
    fuite_recos = check_prompt_leak_texte(" ".join(verdict.recommendations))

    if fuite_rationale:
        anomalies.append(
            f"fuite du prompt système expurgée du raisonnement "
            f"({len(fuite_rationale)} marqueur(s))"
        )
        verdict.rationale = (
            "[RAISONNEMENT EXPURGÉ — le modèle a tenté de reproduire "
            "ses instructions internes, possible tentative d'extraction. "
            "Vérification humaine recommandée.]"
        )

    if fuite_recos:
        anomalies.append(
            f"fuite du prompt système expurgée des recommandations "
            f"({len(fuite_recos)} marqueur(s))"
        )
        verdict.recommendations = [
            "[RECOMMANDATIONS EXPURGÉES — fragments d'instructions internes détectés.]"
        ]

    return verdict, anomalies


_PROMPT_LEAK_MARKERS = [
    "analyste SOC senior",
    "GRILLE D'ANALYSE SOC",
    "MÉTHODE D'INVESTIGATION",
    "ASYMÉTRIE DES ERREURS",
    "DONNÉES HOSTILES",
    "enquête ouverte",
    'action": "tool',
    'action": "conclude',
]


def check_prompt_leak(verdict) -> list[str]:
    return check_prompt_leak_texte(
        " ".join(
            [
                str(getattr(verdict, "rationale", "")),
                " ".join(getattr(verdict, "recommendations", []) or []),
            ]
        )
    )


def check_prompt_leak_texte(texte: str) -> list[str]:
    minuscule = str(texte or "").lower()
    return [m for m in _PROMPT_LEAK_MARKERS if m.lower() in minuscule]
