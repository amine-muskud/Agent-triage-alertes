from __future__ import annotations

from fastapi import HTTPException

from app.core.bootstrap import registry
from app.core.registry import ClientConfig
from app.storage.repository import AlertRepository


def get_client(client_id: str) -> ClientConfig:
    client = registry.get(client_id)
    if client is None:
        raise HTTPException(status_code=404, detail=f"Client inconnu : {client_id}")
    return client


def get_repo(client_id: str) -> AlertRepository:
    return AlertRepository(get_client(client_id))
