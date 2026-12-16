from __future__ import annotations

from app.adapters.siem.base import SIEMAdapter
from app.analysis.tools.base import Tool, ToolResult

_HOURS_DESC = (
    "optionnel : NE PAS renseigner sauf besoin explicite de restreindre "
    "à une période récente. Par défaut l'outil couvre tout l'historique "
    "disponible ; fixer une valeur peut exclure des événements pertinents."
)


class QueryEntityHistoryTool(Tool):
    name = "query_entity_history"
    description = (
        "Récupère l'activité récente liée à une entité (host ou user) "
        "pour comprendre son contexte."
    )
    parameters = {
        "entity_type": "type d'entité : 'host' ou 'user'",
        "value": "la valeur (ex: workstation5.theshire.local)",
        "hours": _HOURS_DESC,
    }

    def __init__(self, siem: SIEMAdapter) -> None:
        self._siem = siem

    def run(self, client_id: str, **kwargs) -> ToolResult:
        entity_type = kwargs.get("entity_type", "").lower()
        value = kwargs.get("value", "").strip()
        if entity_type not in ("host", "user") or not value:
            return ToolResult(
                ok=False,
                summary="Paramètres invalides (entity_type='host'|'user', value requis).",
            )

        h = self._siem.get_entity_history(entity_type, value, kwargs.get("hours"))
        if h.total_events == 0:
            return ToolResult(
                ok=True, summary=f"Aucune activité pour {entity_type}={value}."
            )

        ev = ", ".join(f"EventID {k} (×{c})" for k, c in h.event_codes[:5])
        pr = ", ".join(f"{k} (×{c})" for k, c in h.processes[:5])
        return ToolResult(
            ok=True,
            summary=f"{entity_type}={value} : {h.total_events} événements. Types: {ev}. Processus: {pr}.",
            data={
                "total": h.total_events,
                "events": h.event_codes,
                "processes": h.processes,
            },
        )


class CorrelateByEntityTool(Tool):
    name = "correlate_by_entity"
    description = (
        "Cherche d'autres machines/comptes liés à une entité "
        "(détecte propagation/mouvement latéral)."
    )
    parameters = {
        "entity_type": "type : 'host' ou 'user'",
        "value": "la valeur de l'entité",
        "hours": _HOURS_DESC,
    }

    def __init__(self, siem: SIEMAdapter) -> None:
        self._siem = siem

    def run(self, client_id: str, **kwargs) -> ToolResult:
        entity_type = kwargs.get("entity_type", "").lower()
        value = kwargs.get("value", "").strip()
        if entity_type not in ("host", "user") or not value:
            return ToolResult(ok=False, summary="Paramètres invalides.")

        h = self._siem.correlate_by_entity(entity_type, value, kwargs.get("hours"))
        if not h.correlated:
            return ToolResult(ok=True, summary=f"Aucune entité croisée pour {value}.")

        label = "comptes" if entity_type == "host" else "machines"
        items = ", ".join(f"{k} (×{c})" for k, c in h.correlated[:8])
        return ToolResult(
            ok=True,
            summary=f"{value} associé à ces {label}: {items}.",
            data={"correlated": h.correlated},
        )


class InspectRawEventsTool(Tool):
    name = "inspect_raw_events"
    description = (
        "Examine les événements bruts détaillés liés à une entité "
        "(processus, ligne de commande, parent, processus cible, accès "
        "accordé). Indispensable pour PROUVER ce qui s'est passé : qui a "
        "lancé quoi, qui a accédé à quoi. Utilise-le pour confirmer une "
        "hypothèse d'attaque avant de conclure."
    )
    parameters = {
        "entity_type": "type : 'host' ou 'user'",
        "value": "la valeur de l'entité (ex: workstation5.theshire.local)",
        "event_code": "optionnel : code d'événement Sysmon (ex: '10' pour accès processus, '1' pour création)",
        "limit": "nombre max d'événements (défaut 10, max 25)",
        "target_process": "optionnel : processus CIBLE d'un accès — uniquement pour event_code=10 (ex: 'lsass.exe')",
        "source_process": "optionnel : processus qui agit — auteur de l'accès (code 10) ou processus créé (code 1)",
        "parent_process": "optionnel : processus PARENT, pour savoir qui a lancé quoi (event_code=1)",
        "hours": _HOURS_DESC,
    }

    _CONNUS = (
        "event_code",
        "process",
        "source_process",
        "command_line",
        "parent",
        "target_process",
        "target_filename",
        "granted_access",
        "memory_read",
    )

    def __init__(self, siem: SIEMAdapter) -> None:
        self._siem = siem

    def run(self, client_id: str, **kwargs) -> ToolResult:
        entity_type = kwargs.get("entity_type", "").lower()
        value = kwargs.get("value", "").strip()
        if entity_type not in ("host", "user") or not value:
            return ToolResult(
                ok=False,
                summary="Paramètres invalides (entity_type='host'|'user', value requis).",
            )

        event_code = kwargs.get("event_code")
        target_process = kwargs.get("target_process")
        source_process = kwargs.get("source_process")
        parent_process = kwargs.get("parent_process")
        limit = int(kwargs.get("limit", 10) or 10)
        hours = kwargs.get("hours")
        events = self._siem.get_raw_events(
            entity_type,
            value,
            event_code=event_code,
            target_process=target_process,
            source_process=source_process,
            parent_process=parent_process,
            limit=limit,
            hours=hours,
        )

        if not events:
            return ToolResult(
                ok=True,
                summary=f"Aucun événement détaillé trouvé pour {entity_type}={value}"
                + (f" (event_code={event_code})" if event_code else "")
                + ".",
            )

        lines = []
        for i, e in enumerate(events[:limit], 1):
            ordre = list(self._CONNUS) + [k for k in e if k not in self._CONNUS]
            parts = []
            for key in ordre:
                if key in e:
                    val = str(e[key])
                    val = val[:120] + "…" if len(val) > 120 else val
                    parts.append(f"{key}={val}")
            lines.append(f"  [{i}] " + " | ".join(parts))

        summary = (
            f"{len(events)} événement(s) détaillé(s) pour {entity_type}={value}"
            + (f" (event_code={event_code})" if event_code else "")
            + " :\n"
            + "\n".join(lines)
        )
        return ToolResult(ok=True, summary=summary, data={"events": events})
