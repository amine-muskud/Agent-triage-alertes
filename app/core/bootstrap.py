from __future__ import annotations

from app.core.config import settings
from app.core.registry import ClientConfig, ClientRegistry, SIEMType

registry = ClientRegistry()


def init_registry() -> None:
    if registry.get("client-lab-01") is not None:
        return
    if settings.siem_provider.lower() == "elastic":
        registry.register(
            ClientConfig(
                client_id="client-lab-01",
                name="Lab Elastic (datasets rejoués)",
                siem_type=SIEMType.ELASTIC,
                siem_url=settings.elastic_url,
                siem_username="elastic",
                siem_password=settings.elastic_password,
                db_schema="client_lab_01",
            )
        )
        return
    registry.register(
        ClientConfig(
            client_id="client-lab-01",
            name="Lab de démonstration (télémétrie OTRF rejouée)",
            siem_type=SIEMType.REPLAY,
            siem_url=settings.replay_data_dir,
            siem_username="",
            siem_password="",
            db_schema="client_lab_01",
        )
    )
