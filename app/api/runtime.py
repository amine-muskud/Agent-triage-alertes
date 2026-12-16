from __future__ import annotations

import threading
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

from app.adapters.embeddings.base import EmbeddingAdapter
from app.adapters.llm.base import LLMAdapter
from app.adapters.llm.groq_adapter import GroqLLMAdapter
from app.adapters.llm.openai_compat_adapter import OpenAICompatibleLLMAdapter
from app.adapters.siem.base import SIEMAdapter
from app.adapters.siem.factory import build_siem_adapter
from app.core.config import settings
from app.core.registry import ClientConfig
from app.ingestion.collector import Collector
from app.storage.events import publish
from app.storage.repository import AlertRepository
from app.worker.worker import Worker


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


_lock = threading.Lock()
_llm: dict[str, LLMAdapter] = {}
_siem: dict[str, SIEMAdapter] = {}
_embedder: EmbeddingAdapter | None = None
_embedder_failed = False


def llm_provider() -> str:
    return (
        "openai"
        if settings.llm_provider.lower() in ("openai", "ollama", "vllm")
        else "groq"
    )


def default_model() -> str:
    return settings.openai_model if llm_provider() == "openai" else settings.groq_model


def fallback_model() -> str | None:
    return None if llm_provider() == "openai" else settings.groq_fallback_model


MISSING_GROQ_KEY = (
    "Aucune clé GROQ_API_KEY configurée : renseignez-la dans .env, "
    "ou utilisez un modèle local avec LLM_PROVIDER=openai (Ollama, vLLM)."
)


def get_llm(model: str | None = None) -> LLMAdapter:
    choisi = model or default_model()
    with _lock:
        if choisi not in _llm and llm_provider() == "openai":
            _llm[choisi] = OpenAICompatibleLLMAdapter(
                base_url=settings.openai_base_url,
                model=choisi,
                api_key=settings.openai_api_key,
            )
        if choisi not in _llm:
            if not settings.groq_api_key.strip():
                raise RuntimeError(MISSING_GROQ_KEY)
            repli = settings.groq_fallback_model
            _llm[choisi] = GroqLLMAdapter(
                api_key=settings.groq_api_key,
                model=choisi,
                fallback_model=repli if repli != choisi else None,
            )
        return _llm[choisi]


def get_siem(client: ClientConfig) -> SIEMAdapter:
    with _lock:
        if client.client_id not in _siem:
            _siem[client.client_id] = build_siem_adapter(client)
        return _siem[client.client_id]


def get_embedder() -> EmbeddingAdapter | None:
    global _embedder, _embedder_failed
    with _lock:
        if _embedder is None and not _embedder_failed:
            try:
                from app.adapters.embeddings.local_adapter import LocalEmbeddingAdapter

                _embedder = LocalEmbeddingAdapter()
            except Exception as exc:
                _embedder_failed = True
                print(f"  [warn] embedding local indisponible, RAG désactivé : {exc}")
        return _embedder


def warm_up() -> None:
    def _charger() -> None:
        try:
            get_embedder()
        except Exception:
            pass

    threading.Thread(target=_charger, name="warm-up", daemon=True).start()


@dataclass
class RunState:
    run_id: str
    client_id: str
    status: str = "running"
    started_at: str = field(default_factory=_now)
    finished_at: str | None = None
    queued_at_start: int = 0
    processed: int = 0
    current_case_id: int | None = None
    last_verdict: str | None = None
    error: str | None = None
    target_case_id: int | None = None
    model: str | None = None

    def as_dict(self) -> dict:
        return asdict(self)


_runs: dict[str, RunState] = {}
_stop_flags: dict[str, threading.Event] = {}

_etat_lock = threading.RLock()


def get_run(client_id: str) -> RunState | None:
    return _runs.get(client_id)


def is_running(client_id: str) -> bool:
    run = _runs.get(client_id)
    return run is not None and run.status in ("running", "stopping")


def request_stop(client_id: str) -> bool:
    run = _runs.get(client_id)
    if run is None or run.status != "running":
        return False
    run.status = "stopping"
    _stop_flags.setdefault(client_id, threading.Event()).set()
    return True


def start_run(
    client: ClientConfig,
    replay: bool = False,
    case_id: int | None = None,
    model: str | None = None,
) -> RunState:
    get_llm(model)
    with _etat_lock:
        if is_running(client.client_id):
            raise RuntimeError("Un run est déjà en cours pour ce client.")
        _runs[client.client_id] = RunState(
            run_id=uuid.uuid4().hex[:12],
            client_id=client.client_id,
            target_case_id=case_id,
            model=model,
        )

    repo = AlertRepository(client)
    if replay:
        repo.reset_cases_to_pending()

    en_attente = (
        1
        if case_id is not None
        else sum(1 for c in repo.list_cases() if str(c.get("status")) == "pending")
    )

    run = _runs[client.client_id]
    run.queued_at_start = en_attente
    _stop_flags[client.client_id] = threading.Event()

    threading.Thread(
        target=_executer,
        args=(client, run),
        name=f"run-{run.run_id}",
        daemon=True,
    ).start()

    return run


def _executer(client: ClientConfig, run: RunState) -> None:
    schema = client.db_schema
    stop = _stop_flags[client.client_id]
    repo = AlertRepository(client)
    vus: set[int] = set()

    def base() -> dict:
        return {"run_id": run.run_id, "client_id": client.client_id, "at": _now()}

    publish(
        schema,
        {
            **base(),
            "type": "run_started",
            "queued": run.queued_at_start,
            "model": run.model,
            "case_id": run.target_case_id,
        },
    )

    def annoncer_cas(case_id: int, case: dict | None = None) -> None:
        if case_id in vus:
            return
        vus.add(case_id)
        run.current_case_id = case_id
        case = case or repo.get_case(case_id) or {}
        publish(
            schema,
            {
                **base(),
                "type": "case_started",
                "case_id": case_id,
                "rule_name": case.get("rule_name"),
                "severity": case.get("severity"),
                "occurrence_count": case.get("occurrence_count"),
            },
        )

    def on_step(case_id: int, step) -> None:
        annoncer_cas(case_id)

        publish(
            schema,
            {
                **base(),
                "type": "step",
                "case_id": case_id,
                "n": getattr(step, "n", None),
                "action": getattr(step, "action", None),
                "tool": getattr(step, "tool", None),
                "params": getattr(step, "params", None),
                "thought": getattr(step, "thought", None),
                "observation": getattr(step, "observation", None),
                "open_questions": getattr(step, "open_questions", None),
            },
        )

    def on_done(resultat: dict) -> None:
        run.processed += 1
        run.last_verdict = resultat.get("verdict")
        run.current_case_id = None
        publish(
            schema,
            {**base(), "type": "case_done", **resultat, "processed": run.processed},
        )

    try:
        worker = Worker(
            client, get_llm(run.model), get_siem(client), embedder=get_embedder()
        )

        if run.target_case_id is not None:
            resultat = worker.process_one(
                on_step=on_step,
                on_case_start=annoncer_cas,
                case_id=run.target_case_id,
            )
            if resultat is None:
                raise RuntimeError(
                    f"Cas {run.target_case_id} introuvable ou déjà en cours d'analyse."
                )
            on_done(resultat)
            run.status = "finished"
        else:
            while not stop.is_set():
                resultat = worker.process_one(
                    on_step=on_step,
                    on_case_start=annoncer_cas,
                )
                if resultat is None:
                    break
                on_done(resultat)

            run.status = "stopped" if stop.is_set() else "finished"
    except Exception as exc:
        run.status = "failed"
        run.error = f"{type(exc).__name__}: {exc}"

        try:
            liberes = repo.reset_cases_to_pending(only_status="analyzing")
            if liberes:
                print(f"  [reprise] {liberes} cas remis en file après échec du run")
        except Exception as libre_exc:
            print(f"  [warn] remise en file impossible : {libre_exc}")

        publish(schema, {**base(), "type": "run_failed", "error": run.error})
    finally:
        run.finished_at = _now()
        run.current_case_id = None
        publish(
            schema,
            {
                **base(),
                "type": "run_finished",
                "status": run.status,
                "processed": run.processed,
            },
        )


@dataclass
class CollectState:
    client_id: str
    interval_seconds: int
    status: str = "running"
    started_at: str = field(default_factory=_now)
    stopped_at: str | None = None
    polls: int = 0
    last_poll_at: str | None = None
    last_result: dict | None = None
    total_new_alerts: int = 0
    total_new_cases: int = 0
    consecutive_errors: int = 0
    error: str | None = None

    def as_dict(self) -> dict:
        return asdict(self)


_collectes: dict[str, CollectState] = {}
_collecte_stop: dict[str, threading.Event] = {}


def get_collector_state(client_id: str) -> CollectState | None:
    return _collectes.get(client_id)


def is_collecting(client_id: str) -> bool:
    etat = _collectes.get(client_id)
    return etat is not None and etat.status == "running"


def build_collector(client: ClientConfig) -> Collector:
    return Collector(
        client, get_siem(client), initial_lookback_days=settings.collector_lookback_days
    )


def _enregistrer_passe(etat: CollectState, resultat: dict) -> None:
    etat.polls += 1
    etat.last_poll_at = _now()
    etat.last_result = resultat
    etat.total_new_alerts += int(resultat.get("new_alerts") or 0)
    etat.total_new_cases += int(resultat.get("new_cases") or 0)

    if resultat.get("error"):
        etat.consecutive_errors += 1
        etat.error = resultat["error"]
    else:
        etat.consecutive_errors = 0
        etat.error = None


def collect_now(client: ClientConfig) -> dict:
    resultat = build_collector(client).collect_once()

    etat = _collectes.get(client.client_id)
    if etat is None:
        etat = CollectState(
            client_id=client.client_id,
            interval_seconds=settings.collector_interval_seconds,
            status="stopped",
        )
        _collectes[client.client_id] = etat
    _enregistrer_passe(etat, resultat)

    _publier_collecte(client, resultat, forcer=True)
    return resultat


def _publier_collecte(
    client: ClientConfig, resultat: dict, forcer: bool = False
) -> None:
    if not (forcer or resultat.get("new_alerts") or resultat.get("error")):
        return
    publish(
        client.db_schema,
        {
            "type": "collect_done",
            "client_id": client.client_id,
            "at": _now(),
            **{
                k: resultat.get(k)
                for k in (
                    "since",
                    "since_origin",
                    "fetched",
                    "new_alerts",
                    "duplicates",
                    "new_cases",
                    "attached",
                    "case_ids",
                    "error",
                )
            },
        },
    )


def start_collector(
    client: ClientConfig, interval_seconds: int | None = None
) -> CollectState:
    intervalle = max(10, int(interval_seconds or settings.collector_interval_seconds))

    with _etat_lock:
        if is_collecting(client.client_id):
            raise RuntimeError("La collecte tourne déjà pour ce client.")
        etat = CollectState(client_id=client.client_id, interval_seconds=intervalle)
        _collectes[client.client_id] = etat
        _collecte_stop[client.client_id] = threading.Event()

    threading.Thread(
        target=_boucle_collecte,
        args=(client, etat),
        name=f"collect-{client.client_id}",
        daemon=True,
    ).start()
    return etat


def stop_collector(client_id: str) -> bool:
    etat = _collectes.get(client_id)
    if etat is None or etat.status != "running":
        return False
    _collecte_stop.setdefault(client_id, threading.Event()).set()
    return True


MAX_ERREURS_COLLECTE = 10


def _boucle_collecte(client: ClientConfig, etat: CollectState) -> None:
    stop = _collecte_stop[client.client_id]
    collecteur = build_collector(client)

    publish(
        client.db_schema,
        {
            "type": "collect_started",
            "client_id": client.client_id,
            "at": _now(),
            "interval_seconds": etat.interval_seconds,
        },
    )

    try:
        while not stop.is_set():
            resultat = collecteur.collect_once()
            _enregistrer_passe(etat, resultat)

            if etat.consecutive_errors >= MAX_ERREURS_COLLECTE:
                etat.status = "failed"
                _publier_collecte(client, resultat, forcer=True)
                break

            _publier_collecte(client, resultat)

            stop.wait(etat.interval_seconds)

        if etat.status == "running":
            etat.status = "stopped"
    except Exception as exc:
        etat.status = "failed"
        etat.error = f"{type(exc).__name__}: {exc}"
    finally:
        etat.stopped_at = _now()
        publish(
            client.db_schema,
            {
                "type": "collect_stopped",
                "client_id": client.client_id,
                "at": _now(),
                "status": etat.status,
                "polls": etat.polls,
                "total_new_alerts": etat.total_new_alerts,
                "total_new_cases": etat.total_new_cases,
                "error": etat.error,
            },
        )
