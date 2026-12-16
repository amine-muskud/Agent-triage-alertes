from __future__ import annotations

from fastapi import APIRouter, HTTPException

from app.api.deps import get_repo as _get_repo

router = APIRouter(prefix="/clients/{client_id}", tags=["alertes"])


@router.get("/cases")
def list_cases(client_id: str) -> dict:
    repo = _get_repo(client_id)
    cases = repo.list_cases()
    return {"client_id": client_id, "count": len(cases), "cases": cases}


@router.get("/alerts")
def list_alerts(client_id: str, limit: int = 20) -> dict:
    repo = _get_repo(client_id)
    alerts = repo.recent_alerts(limit=limit)
    return {"client_id": client_id, "count": len(alerts), "alerts": alerts}


@router.get("/stats")
def stats(client_id: str) -> dict:
    repo = _get_repo(client_id)
    agregats = repo.aggregate_stats()
    return {
        "client_id": client_id,
        "total_alerts": repo.count_alerts(),
        "total_cases": sum(agregats["by_status"].values()),
        **agregats,
    }


@router.get("/cases/{case_id}")
def get_case_detail(client_id: str, case_id: int) -> dict:
    repo = _get_repo(client_id)
    case = repo.get_case(case_id)
    if case is None:
        raise HTTPException(status_code=404, detail=f"Cas inconnu : {case_id}")

    verdict = repo.get_verdict(case_id)
    alerts = repo.get_case_alerts(case_id)
    audit = repo.list_audit(case_id=case_id)

    return {
        "client_id": client_id,
        "case": case,
        "alerts": alerts,
        "verdict": verdict,
        "audit": audit,
    }


@router.post("/cases/{case_id}/feedback")
def submit_feedback(client_id: str, case_id: int, payload: dict) -> dict:
    repo = _get_repo(client_id)
    memory_id = payload.get("memory_id") or repo.get_memory_id_for_case(case_id)

    if memory_id is None:
        from app.api.runtime import get_embedder

        memory_id = repo.ensure_case_memory(case_id, get_embedder())

    if memory_id is None:
        raise HTTPException(
            status_code=409,
            detail=(
                "Ce cas n'a pas encore de verdict à valider, ou la mémoire "
                "vectorielle est indisponible."
            ),
        )

    analyste = payload.get("analyst")
    ok = repo.record_human_feedback(
        memory_id=memory_id,
        validated=bool(payload.get("validated", True)),
        human_verdict=payload.get("human_verdict"),
        comment=payload.get("comment"),
        analyst=str(analyste)[:120] if analyste else None,
    )
    if not ok:
        raise HTTPException(
            status_code=404, detail=f"Entrée mémoire inconnue : {memory_id}"
        )
    return {"status": "ok", "case_id": case_id, "memory_id": memory_id}


@router.get("/evaluation")
def evaluation(client_id: str) -> dict:
    from app.api.deps import get_client

    client = get_client(client_id)

    try:
        from evaluation.runner import evaluate_persisted, metrics_dict
    except ImportError as exc:
        raise HTTPException(
            status_code=503,
            detail=f"Harnais d'évaluation indisponible : {exc}",
        ) from exc

    try:
        resultats, ecartes = evaluate_persisted(client, verbose=False)
    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=503,
            detail=(
                "Golden dataset introuvable "
                "(evaluation/golden/dataset.json, chemin relatif au "
                "répertoire de lancement de l'API)."
            ),
        ) from exc

    return {"client_id": client_id, **metrics_dict(resultats, ecartes)}
