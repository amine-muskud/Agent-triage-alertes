from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import agent, alerts
from app.core.bootstrap import init_registry
from app.core.config import settings


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_registry()
    _initialiser_schemas()
    from app.api.runtime import warm_up

    warm_up()
    _liberer_cas_bloques()
    yield


def _initialiser_schemas() -> None:
    import time

    from app.core.bootstrap import registry
    from app.storage.repository import AlertRepository

    for client in registry.all_clients():
        for tentative in range(10):
            try:
                AlertRepository(client).ensure_schema()
                break
            except Exception as exc:
                if tentative == 9:
                    print(
                        f"  [warn] schéma indisponible pour {client.client_id} : {exc}"
                    )
                else:
                    time.sleep(2)


def _liberer_cas_bloques() -> None:
    from app.core.bootstrap import registry
    from app.storage.repository import AlertRepository

    for client in registry.all_clients():
        try:
            n = AlertRepository(client).reset_cases_to_pending(only_status="analyzing")
            if n:
                print(
                    f"  [reprise] {n} cas remis en file pour {client.client_id} "
                    f"(worker interrompu)"
                )
        except Exception as exc:
            print(f"  [warn] rattrapage impossible pour {client.client_id} : {exc}")


app = FastAPI(
    title="AI Alert Triage Agent",
    description="Agent IA de triage d'alertes de sécurité (SIEM) : enquête outillée, garde-fous déterministes, humain dans la boucle.",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in settings.cors_origins.split(",") if o.strip()],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(alerts.router)
app.include_router(agent.router)


@app.get("/health")
def health() -> dict:
    from app.api.runtime import default_model, llm_provider

    return {
        "status": "ok",
        "service": "ai-alert-triage-agent",
        "environment": settings.environment,
        "siem_provider": settings.siem_provider,
        "llm_provider": llm_provider(),
        "model": default_model(),
    }
