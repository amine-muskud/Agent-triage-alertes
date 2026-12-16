from __future__ import annotations

import threading

from groq import Groq

CONTEXTE_MINIMAL = 32_768

CAPACITE_REQUISE = "json_mode"

_cache: list[dict] | None = None
_cache_lock = threading.Lock()


def _mesurer_tpm(client: Groq, modele: str) -> int | None:
    try:
        reponse = client.chat.completions.with_raw_response.create(
            model=modele,
            messages=[{"role": "user", "content": "ok"}],
            max_tokens=1,
            temperature=0,
        )
        valeur = reponse.headers.get("x-ratelimit-limit-tokens")
        return int(valeur) if valeur else None
    except Exception:
        return None


def lister_modeles(
    api_key: str, mesurer: bool = True, rafraichir: bool = False
) -> list[dict]:
    global _cache
    with _cache_lock:
        if _cache is not None and not rafraichir:
            return _cache

        client = Groq(api_key=api_key)
        retenus: list[dict] = []

        for modele in client.models.list().data:
            d = modele.model_dump()
            if not d.get("active", True):
                continue
            entrees = d.get("input_modalities") or []
            sorties = d.get("output_modalities") or []
            capacites = d.get("supported_features") or []
            contexte = d.get("context_window") or 0

            if "text" not in entrees or "text" not in sorties:
                continue
            if CAPACITE_REQUISE not in capacites:
                continue
            if contexte < CONTEXTE_MINIMAL:
                continue

            retenus.append(
                {
                    "id": d["id"],
                    "name": d.get("name") or d["id"],
                    "owned_by": d.get("owned_by"),
                    "context_window": contexte,
                    "max_output": d.get("max_completion_tokens"),
                    "features": capacites,
                    "reasoning": "reasoning" in capacites,
                    "tpm": _mesurer_tpm(client, d["id"]) if mesurer else None,
                }
            )

        retenus.sort(key=lambda m: (-(m["tpm"] or 0), -(m["context_window"] or 0)))
        _cache = retenus
        return retenus
