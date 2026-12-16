from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class SIEMType(str, Enum):
    ELASTIC = "elastic"
    REPLAY = "replay"


class ClientStatus(str, Enum):
    ACTIVE = "active"
    SUSPENDED = "suspended"


@dataclass
class ClientConfig:
    client_id: str
    name: str
    siem_type: SIEMType
    siem_url: str
    siem_username: str
    siem_password: str
    db_schema: str
    status: ClientStatus = ClientStatus.ACTIVE
    poll_interval_seconds: int = 60
    max_alerts_per_poll: int = 200


class ClientRegistry:
    def __init__(self) -> None:
        self._clients: dict[str, ClientConfig] = {}

    def register(self, client: ClientConfig) -> None:
        if client.client_id in self._clients:
            raise ValueError(f"Client déjà enregistré : {client.client_id}")
        self._clients[client.client_id] = client

    def get(self, client_id: str) -> ClientConfig | None:
        return self._clients.get(client_id)

    def active_clients(self) -> list[ClientConfig]:
        return [c for c in self._clients.values() if c.status == ClientStatus.ACTIVE]

    def all_clients(self) -> list[ClientConfig]:
        return list(self._clients.values())

    def suspend(self, client_id: str) -> None:
        if c := self._clients.get(client_id):
            c.status = ClientStatus.SUSPENDED

    def activate(self, client_id: str) -> None:
        if c := self._clients.get(client_id):
            c.status = ClientStatus.ACTIVE
