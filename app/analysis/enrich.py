from __future__ import annotations


def extract_alert_details(raw: dict) -> dict:
    if not raw:
        return {}

    def get(*paths):
        for path in paths:
            if path in raw and raw[path]:
                return raw[path]
            cur = raw
            ok = True
            for part in path.split("."):
                if isinstance(cur, dict) and part in cur:
                    cur = cur[part]
                else:
                    ok = False
                    break
            if ok and cur:
                return cur
        return None

    details = {
        "process_name": get("process.name", "winlog.event_data.Image"),
        "process_cmd": get("process.command_line", "winlog.event_data.CommandLine"),
        "parent_process": get("process.parent.name", "winlog.event_data.ParentImage"),
        "parent_cmd": get(
            "process.parent.command_line", "winlog.event_data.ParentCommandLine"
        ),
        "target_process": get("winlog.event_data.TargetImage", "process.target.name"),
        "target_filename": get("winlog.event_data.TargetFilename"),
        "event_code": get("event.code", "winlog.event_id"),
        "event_action": get("event.action"),
        "granted_access": get("winlog.event_data.GrantedAccess"),
        "user": get("user.name", "winlog.event_data.User"),
        "logon_id": get("winlog.event_data.LogonId"),
    }
    from app.analysis.security import sanitize_field

    result = {}
    for k, v in details.items():
        if v:
            result[k] = sanitize_field(str(v), max_len=300)
    return result


def build_case_summary(case: dict, alerts: list[dict], verdict=None) -> str:
    parts = [f"Règle: {case.get('rule_name', '')}"]
    parts.append(f"Sévérité: {case.get('severity', '')}")

    if alerts:
        details = extract_alert_details(alerts[0].get("raw", {}))
        for key in (
            "source_process",
            "process_name",
            "target_process",
            "granted_access",
            "process_cmd",
            "parent_process",
        ):
            if key in details:
                val = str(details[key])[:120]
                parts.append(f"{key}={val}")

    if verdict is not None:
        if getattr(verdict, "mitre", None):
            parts.append(f"MITRE: {', '.join(verdict.mitre)}")

    return " | ".join(parts)


def build_precedents_context(
    repo,
    embedder,
    case: dict,
    alerts: list[dict],
    top_k: int = 3,
    min_similarity: float = 0.5,
) -> str:
    if repo is None or embedder is None:
        return ""

    try:
        summary = build_case_summary(case, alerts)
        vec = embedder.embed(summary)
        candidates = repo.search_similar_cases(
            vec,
            limit=top_k,
            validated_only=True,
            exclude_case_id=case.get("id"),
        )
    except Exception:
        return ""

    precedents = [c for c in candidates if c.get("similarity", 0) >= min_similarity]
    if not precedents:
        return ""

    lines = [
        "",
        "═══ PRÉCÉDENTS SIMILAIRES (contexte indicatif) ═══",
        "Voici des cas passés similaires, déjà tranchés par un analyste humain. "
        "Ils sont donnés à TITRE INDICATIF pour t'aider à te situer. "
        "NE COPIE PAS leur verdict : mène ta propre enquête sur CE cas et conclus "
        "de façon indépendante. Un précédent similaire n'est pas une preuve.",
    ]
    for i, p in enumerate(precedents, 1):
        verdict_ref = p.get("human_verdict") or p.get("verdict")
        lines.append(
            f"  {i}. [similarité {p['similarity']:.0%}] {p['summary'][:100]}"
            f"\n     → tranché par l'analyste : {verdict_ref}"
            + (f" (note: {p['human_comment'][:80]})" if p.get("human_comment") else "")
        )
    return "\n".join(lines)
