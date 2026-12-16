from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass
class NormalizedAlert:
    source_id: str
    client_id: str
    rule_name: str
    severity: str
    timestamp: datetime
    entities: dict[str, Any] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass
class EntityHistory:
    total_events: int = 0
    event_codes: list[tuple[str, int]] = field(default_factory=list)
    processes: list[tuple[str, int]] = field(default_factory=list)
    correlated: list[tuple[str, int]] = field(default_factory=list)


class SIEMAdapter(ABC):
    @abstractmethod
    def health_check(self) -> bool: ...

    @abstractmethod
    def fetch_alerts(self, since: datetime) -> list[NormalizedAlert]: ...

    @abstractmethod
    def get_entity_history(
        self, entity_type: str, value: str, hours: int = 24
    ) -> EntityHistory: ...

    @abstractmethod
    def correlate_by_entity(
        self, entity_type: str, value: str, hours: int = 24
    ) -> EntityHistory: ...

    @abstractmethod
    def get_raw_events(
        self,
        entity_type: str,
        value: str,
        event_code: str | None = None,
        limit: int = 10,
    ) -> list[dict]: ...
