from __future__ import annotations

from app.adapters.siem.base import SIEMAdapter
from app.adapters.siem.elastic_adapter import ElasticSIEMAdapter
from app.adapters.siem.replay_adapter import ReplaySIEMAdapter
from app.core.registry import ClientConfig, SIEMType


def build_siem_adapter(client: ClientConfig) -> SIEMAdapter:
    if client.siem_type == SIEMType.ELASTIC:
        return ElasticSIEMAdapter(
            url=client.siem_url,
            username=client.siem_username,
            password=client.siem_password,
            client_id=client.client_id,
            max_alerts=client.max_alerts_per_poll,
        )

    if client.siem_type == SIEMType.REPLAY:
        return ReplaySIEMAdapter(
            client_id=client.client_id,
            data_dir=client.siem_url or None,
            max_alerts=client.max_alerts_per_poll,
        )

    raise NotImplementedError(
        f"Adaptateur non implémenté pour : {client.siem_type.value}"
    )
