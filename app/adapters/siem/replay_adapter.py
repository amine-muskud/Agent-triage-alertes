from __future__ import annotations

import gzip
import json
import threading
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.adapters.siem.base import EntityHistory, NormalizedAlert, SIEMAdapter
from app.adapters.siem.elastic_adapter import (
    _access_rank,
    normalize_alert,
    summarize_event,
)

DEFAULT_DATA_DIR = Path(__file__).resolve().parents[3] / "demo" / "data"

_FIELDS = {"host": "host.name", "user": "user.name"}


def _get(doc: dict, path: str):
    cur = doc
    for part in path.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def _parse(ts: str) -> datetime:
    return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))


def _read_jsonl_gz(path: Path) -> list[dict]:
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


class ReplaySIEMAdapter(SIEMAdapter):
    def __init__(
        self,
        client_id: str,
        data_dir: str | Path | None = None,
        max_alerts: int = 200,
        now: datetime | None = None,
    ) -> None:
        self._client_id = client_id
        self._max_alerts = max_alerts
        self._data_dir = Path(data_dir) if data_dir else DEFAULT_DATA_DIR
        self._now = now
        self._lock = threading.Lock()
        self._events: list[dict] | None = None
        self._alerts: list[dict] | None = None

    def _load(self) -> None:
        if self._events is not None:
            return
        with self._lock:
            if self._events is not None:
                return
            manifest = json.loads(
                (self._data_dir / "manifest.json").read_text(encoding="utf-8")
            )
            events = _read_jsonl_gz(self._data_dir / "events.jsonl.gz")
            alerts = _read_jsonl_gz(self._data_dir / "alerts.jsonl.gz")

            anchor = self._now or datetime.now(timezone.utc)
            offsets = {
                d["name"]: d.get("offset_minutes", 0)
                for d in manifest.get("datasets", [])
            }
            latest: dict[str, datetime] = {}
            for doc in events:
                name = _get(doc, "labels.dataset")
                ts = _parse(doc["@timestamp"])
                if name not in latest or ts > latest[name]:
                    latest[name] = ts
            shifts = {
                name: (anchor - timedelta(minutes=offsets.get(name, 0))) - last
                for name, last in latest.items()
            }

            for doc in events + alerts:
                shift = shifts.get(_get(doc, "labels.dataset"))
                if shift is None:
                    continue
                doc["@timestamp"] = (_parse(doc["@timestamp"]) + shift).isoformat()
                if "kibana.alert.original_time" in doc:
                    doc["kibana.alert.original_time"] = doc["@timestamp"]
                doc["_ts"] = _parse(doc["@timestamp"])

            events.sort(key=lambda d: d["_ts"])
            alerts.sort(key=lambda d: d["_ts"])
            self._alerts = alerts
            self._events = events

    def _match_entity(self, doc: dict, entity_type: str, value: str) -> bool:
        found = _get(doc, _FIELDS[entity_type])
        return found is not None and str(found).lower() == value.lower()

    def _scope(self, entity_type: str, value: str, hours) -> list[dict]:
        self._load()
        if entity_type not in _FIELDS or not value:
            return []
        since = None
        if hours:
            anchor = self._now or datetime.now(timezone.utc)
            since = anchor - timedelta(hours=min(int(hours), 168))
        return [
            d
            for d in self._events
            if self._match_entity(d, entity_type, value)
            and (since is None or d["_ts"] >= since)
        ]

    @staticmethod
    def _public(doc: dict) -> dict:
        return {k: v for k, v in doc.items() if k not in ("_id", "_ts")}

    def health_check(self) -> bool:
        try:
            self._load()
            return True
        except Exception:
            return False

    def fetch_alerts(self, since: datetime) -> list[NormalizedAlert]:
        try:
            self._load()
        except Exception as exc:
            print(f"[ReplaySIEMAdapter] jeu de démo illisible : {exc}")
            return []
        if since.tzinfo is None:
            since = since.replace(tzinfo=timezone.utc)
        selected = [
            a
            for a in self._alerts
            if a["_ts"] >= since
            and a.get("kibana.alert.building_block_type") != "default"
        ]
        return [
            normalize_alert(a["_id"], self._public(a), self._client_id)
            for a in selected[: self._max_alerts]
        ]

    def get_entity_history(
        self, entity_type: str, value: str, hours: int | None = None
    ) -> EntityHistory:
        docs = self._scope(entity_type, value, hours)
        if not docs:
            return EntityHistory()
        codes = Counter(
            str(_get(d, "event.code")) for d in docs if _get(d, "event.code")
        )
        processes = Counter(
            str(_get(d, "process.name")) for d in docs if _get(d, "process.name")
        )
        return EntityHistory(
            total_events=len(docs),
            event_codes=codes.most_common(8),
            processes=processes.most_common(8),
        )

    def correlate_by_entity(
        self, entity_type: str, value: str, hours: int | None = None
    ) -> EntityHistory:
        docs = self._scope(entity_type, value, hours)
        cross = "user" if entity_type == "host" else "host"
        values = Counter(
            str(_get(d, _FIELDS[cross])) for d in docs if _get(d, _FIELDS[cross])
        )
        return EntityHistory(correlated=values.most_common(10))

    def get_raw_events(
        self,
        entity_type,
        value,
        event_code=None,
        target_process=None,
        source_process=None,
        parent_process=None,
        limit=10,
        hours=None,
    ):
        limit = min(int(limit or 10), 25)
        docs = self._scope(entity_type, value, hours)

        def contains(doc: dict, path: str, needle) -> bool:
            return str(needle).lower() in str(_get(doc, path) or "").lower()

        if event_code:
            docs = [d for d in docs if str(_get(d, "event.code")) == str(event_code)]
        if target_process:
            docs = [
                d
                for d in docs
                if contains(d, "winlog.event_data.TargetImage", target_process)
            ]
        if source_process:
            docs = [
                d
                for d in docs
                if contains(d, "winlog.event_data.SourceImage", source_process)
                or contains(d, "winlog.event_data.Image", source_process)
            ]
        if parent_process:
            docs = [
                d
                for d in docs
                if contains(d, "winlog.event_data.ParentImage", parent_process)
            ]

        with_access = [d for d in docs if _get(d, "winlog.event_data.GrantedAccess")]
        without_access = [
            d for d in docs if not _get(d, "winlog.event_data.GrantedAccess")
        ]
        with_access.sort(
            key=lambda d: (str(_get(d, "winlog.event_data.GrantedAccess")), d["_ts"]),
            reverse=True,
        )
        without_access.sort(key=lambda d: d["_ts"], reverse=True)
        window = (with_access + without_access)[: min(limit * 5, 100)]

        events = [summarize_event(self._public(d)) for d in window]
        events.sort(key=_access_rank, reverse=True)
        return events[:limit]
