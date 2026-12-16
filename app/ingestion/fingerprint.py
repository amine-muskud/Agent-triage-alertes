from __future__ import annotations

import hashlib

from app.adapters.siem.base import NormalizedAlert

FINGERPRINT_RULES: list[tuple[str, list[str]]] = [
    ("lsass", ["host", "user"]),
    ("credential", ["host", "user"]),
    ("psexec", ["host", "user", "process"]),
    ("lateral", ["host", "user", "process"]),
    ("brute", ["source_ip", "user"]),
    ("powershell", ["host", "user", "process"]),
]

DEFAULT_ENTITIES = ["host", "user", "process"]


def _select_entities(rule_name: str) -> list[str]:
    name = rule_name.lower()
    for pattern, entities in FINGERPRINT_RULES:
        if pattern in name:
            return entities
    return DEFAULT_ENTITIES


def compute_fingerprint(alert: NormalizedAlert) -> str:
    entity_keys = _select_entities(alert.rule_name)

    parts = [alert.client_id, alert.rule_name.lower().strip()]
    for key in entity_keys:
        value = alert.entities.get(key)
        normalized = str(value).lower().strip() if value else "∅"
        parts.append(f"{key}={normalized}")

    raw = "|".join(parts)
    return hashlib.sha256(raw.encode()).hexdigest()[:32]
