from __future__ import annotations

from datetime import datetime, timezone

from app.adapters.siem.base import SIEMAdapter
from app.core.registry import ClientConfig, SIEMType
from app.ingestion.collector import Collector

CLIENT = ClientConfig(
    client_id="client-test",
    name="test",
    siem_type=SIEMType.REPLAY,
    siem_url="",
    siem_username="",
    siem_password="",
    db_schema="client_test",
)


class MemoryRepo:
    def __init__(self):
        self.alerts: dict[str, object] = {}
        self.cases: dict[str, int] = {}

    def last_alert_timestamp(self):
        return max((a.timestamp for a in self.alerts.values()), default=None)

    def save_alert(self, alert) -> bool:
        if alert.source_id in self.alerts:
            return False
        self.alerts[alert.source_id] = alert
        return True

    def upsert_case(self, alert, fingerprint):
        if fingerprint in self.cases:
            return self.cases[fingerprint], False
        self.cases[fingerprint] = len(self.cases) + 1
        return self.cases[fingerprint], True


class StubSIEM(SIEMAdapter):
    def __init__(self, alerts=None, raises=None, healthy=True):
        self._alerts, self._raises, self._healthy = alerts or [], raises, healthy
        self.since: list[datetime] = []

    def health_check(self):
        return self._healthy

    def fetch_alerts(self, since):
        self.since.append(since)
        if self._raises:
            raise self._raises
        return list(self._alerts)

    def get_entity_history(self, *a, **k): ...

    def correlate_by_entity(self, *a, **k): ...

    def get_raw_events(self, *a, **k):
        return []


def test_collection_deduplicates_and_groups(replay_alerts):
    repo = MemoryRepo()
    collector = Collector(CLIENT, StubSIEM(replay_alerts), repo=repo)
    first = collector.collect_once()
    assert first["fetched"] == 19 and first["new_alerts"] == 19
    assert first["new_cases"] == 10 and first["attached"] == 9
    assert "première collecte" in first["since_origin"]

    second = collector.collect_once()
    assert second["duplicates"] == 19 and second["new_alerts"] == 0
    assert second["since_origin"] == "dernière alerte connue"


def test_siem_exception_is_reported_not_raised():
    r = Collector(
        CLIENT, StubSIEM(raises=ConnectionError("refused")), repo=MemoryRepo()
    ).collect_once()
    assert r["error"].startswith("ConnectionError") and r["fetched"] == 0


def test_silent_siem_outage_is_detected():
    r = Collector(CLIENT, StubSIEM(healthy=False), repo=MemoryRepo()).collect_once()
    assert "injoignable" in r["error"]


def test_empty_but_healthy_siem_is_not_an_error():
    r = Collector(CLIENT, StubSIEM(healthy=True), repo=MemoryRepo()).collect_once()
    assert r["error"] is None and r["fetched"] == 0


def test_initial_lookback_window():
    siem = StubSIEM()
    Collector(CLIENT, siem, repo=MemoryRepo(), initial_lookback_days=7).collect_once()
    delta = datetime.now(timezone.utc) - siem.since[0]
    assert 6.9 < delta.total_seconds() / 86400 < 7.1
