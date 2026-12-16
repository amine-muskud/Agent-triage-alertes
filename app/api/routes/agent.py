from __future__ import annotations

import asyncio
import json
import time
from typing import AsyncIterator

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import StreamingResponse

from app.api import runtime
from app.api.deps import get_client, get_repo
from app.core.config import settings
from app.storage.events import listen_async

router = APIRouter(prefix="/clients/{client_id}", tags=["agent"])


@router.post("/run")
def start_run(client_id: str, payload: dict | None = None) -> dict:
    client = get_client(client_id)
    replay = bool((payload or {}).get("replay", False))
    modele = (payload or {}).get("model") or None

    try:
        run = runtime.start_run(client, replay=replay, model=modele)
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    return {"client_id": client_id, "run": run.as_dict()}


@router.post("/run/stop")
def stop_run(client_id: str) -> dict:
    get_client(client_id)
    arrete = runtime.request_stop(client_id)
    if not arrete:
        raise HTTPException(
            status_code=409, detail="Aucun run en cours pour ce client."
        )
    run = runtime.get_run(client_id)
    return {"client_id": client_id, "run": run.as_dict() if run else None}


@router.get("/run/status")
def run_status(client_id: str) -> dict:
    get_client(client_id)
    repo = get_repo(client_id)

    compteurs = {"pending": 0, "analyzing": 0, "done": 0}
    for case in repo.list_cases():
        statut = str(case.get("status") or "")
        if statut in compteurs:
            compteurs[statut] += 1

    run = runtime.get_run(client_id)
    return {
        "client_id": client_id,
        "queue": compteurs,
        "running": runtime.is_running(client_id),
        "run": run.as_dict() if run else None,
    }


_DUREE_MAX_FLUX = 30 * 60


@router.post("/cases/{case_id}/reanalyze")
def reanalyze(client_id: str, case_id: int, payload: dict | None = None) -> dict:
    client = get_client(client_id)
    repo = get_repo(client_id)

    if repo.get_case(case_id) is None:
        raise HTTPException(status_code=404, detail=f"Cas inconnu : {case_id}")

    try:
        run = runtime.start_run(
            client, case_id=case_id, model=(payload or {}).get("model") or None
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    return {"client_id": client_id, "case_id": case_id, "run": run.as_dict()}


@router.get("/models")
def models(client_id: str, refresh: bool = False) -> dict:
    get_client(client_id)
    from app.adapters.llm.catalogue import lister_modeles

    try:
        if runtime.llm_provider() == "openai":
            modeles = runtime.get_llm().list_models()
        elif not settings.groq_api_key.strip():
            raise RuntimeError(runtime.MISSING_GROQ_KEY)
        else:
            modeles = lister_modeles(settings.groq_api_key, rafraichir=refresh)
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail=f"Catalogue de modèles injoignable : {exc}",
        ) from exc

    return {
        "client_id": client_id,
        "provider": runtime.llm_provider(),
        "default": runtime.default_model(),
        "fallback": runtime.fallback_model(),
        "models": modeles,
    }


@router.post("/collect/once")
def collect_once(client_id: str) -> dict:
    client = get_client(client_id)
    return {"client_id": client_id, "result": runtime.collect_now(client)}


@router.post("/collect/start")
def collect_start(client_id: str, payload: dict | None = None) -> dict:
    client = get_client(client_id)
    intervalle = (payload or {}).get("interval_seconds")
    try:
        etat = runtime.start_collector(client, interval_seconds=intervalle)
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {"client_id": client_id, "collector": etat.as_dict()}


@router.post("/collect/stop")
def collect_stop(client_id: str) -> dict:
    get_client(client_id)
    if not runtime.stop_collector(client_id):
        raise HTTPException(
            status_code=409, detail="Aucune collecte en cours pour ce client."
        )
    etat = runtime.get_collector_state(client_id)
    return {"client_id": client_id, "collector": etat.as_dict() if etat else None}


@router.get("/collect/status")
def collect_status(client_id: str) -> dict:
    client = get_client(client_id)
    etat = runtime.get_collector_state(client_id)

    depuis, origine = runtime.build_collector(client).next_window()
    return {
        "client_id": client_id,
        "running": runtime.is_collecting(client_id),
        "collector": etat.as_dict() if etat else None,
        "next_since": depuis.isoformat(),
        "next_since_origin": origine,
    }


def _sse(evenement: str, donnees: dict) -> str:
    return f"event: {evenement}\ndata: {json.dumps(donnees, ensure_ascii=False, default=str)}\n\n"


@router.get("/stream")
async def stream(client_id: str, request: Request) -> StreamingResponse:
    client = get_client(client_id)

    async def evenements() -> AsyncIterator[str]:
        debut = time.monotonic()

        run = runtime.get_run(client_id)
        yield _sse(
            "hello",
            {
                "client_id": client_id,
                "running": runtime.is_running(client_id),
                "run": run.as_dict() if run else None,
            },
        )

        try:
            async for evenement in listen_async(client.db_schema, timeout=15.0):
                if await request.is_disconnected():
                    break
                if time.monotonic() - debut > _DUREE_MAX_FLUX:
                    break
                if evenement is None:
                    yield ": ping\n\n"
                    continue
                yield _sse(str(evenement.get("type") or "message"), evenement)
        except asyncio.CancelledError:
            raise

    return StreamingResponse(
        evenements(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache, no-transform",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.post("/cases/{case_id}/ask")
def ask(client_id: str, case_id: int, payload: dict) -> dict:
    from app.analysis.qa import answer

    repo = get_repo(client_id)
    case = repo.get_case(case_id)
    if case is None:
        raise HTTPException(status_code=404, detail=f"Cas inconnu : {case_id}")

    question = str((payload or {}).get("question") or "").strip()
    if not question:
        raise HTTPException(status_code=400, detail="Question vide.")

    historique = (payload or {}).get("history") or []
    if not isinstance(historique, list):
        historique = []

    try:
        resultat = answer(
            llm=runtime.get_llm(),
            case=case,
            alerts=repo.get_case_alerts(case_id),
            verdict=repo.get_verdict(case_id),
            question=question,
            history=historique,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail=f"Le modèle n'a pas pu répondre : {type(exc).__name__}",
        ) from exc

    return {"client_id": client_id, "case_id": case_id, **resultat}
