from __future__ import annotations

from datetime import timedelta

from app.ingestion.fingerprint import compute_fingerprint
from tests.conftest import FIXED_NOW


def test_replay_produces_expected_alert_mix(replay_alerts):
    assert len(replay_alerts) == 19
    rules = {}
    for a in replay_alerts:
        rules[a.rule_name] = rules.get(a.rule_name, 0) + 1
        assert a.client_id == "client-test"
        assert a.severity in {"low", "medium", "high", "critical"}
        assert a.timestamp <= FIXED_NOW
    assert rules["Accès au processus LSASS"] == 12
    assert rules["Exécution de whoami"] == 3


def test_timestamps_are_shifted_close_to_now(replay_alerts):
    newest = max(a.timestamp for a in replay_alerts)
    assert FIXED_NOW - newest < timedelta(hours=2)


def test_since_filter(replay):
    assert replay.fetch_alerts(since=FIXED_NOW) == []


def test_deduplication_groups_alerts_into_cases(replay_alerts):
    fingerprints = {compute_fingerprint(a) for a in replay_alerts}
    assert len(fingerprints) == 10


def test_entity_history_and_correlation(replay):
    host = "workstation5.theshire.local"
    hist = replay.get_entity_history("host", host, hours=24)
    assert hist.total_events > 1000
    assert hist.processes
    corr = replay.correlate_by_entity("host", host, hours=24)
    assert corr.correlated


def test_raw_events_rank_suspicious_lsass_access_first(replay):
    events = replay.get_raw_events(
        "host",
        "workstation5.theshire.local",
        event_code="10",
        target_process="lsass.exe",
        limit=5,
        hours=24,
    )
    assert events
    assert all("lsass" in str(e.get("target_process", "")).lower() for e in events)
    assert str(events[0].get("memory_read", "")).startswith("OUI")
    assert "powershell" in events[0]["source_process"].lower()
    assert "PROCESS_VM_READ" in events[0]["granted_access"]


def test_raw_events_respect_limit_cap(replay):
    events = replay.get_raw_events(
        "host", "workstation5.theshire.local", limit=500, hours=24
    )
    assert 0 < len(events) <= 25


def test_unknown_entity_returns_nothing(replay):
    assert replay.get_raw_events("host", "nope.example", hours=24) == []
    assert replay.get_entity_history("host", "nope.example").total_events == 0
