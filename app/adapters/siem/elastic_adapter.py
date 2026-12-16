from __future__ import annotations

from datetime import datetime, timezone

from elasticsearch import Elasticsearch

from app.adapters.siem.base import EntityHistory, NormalizedAlert, SIEMAdapter

DETECTION_ALERTS_INDEX = ".alerts-security.alerts-default"
EVENTS_INDEX = "winlogbeat-securitydatasets"
SEVERITY_MAP = {
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}

_ACCESS_RIGHTS = [
    (0x0001, "PROCESS_TERMINATE"),
    (0x0002, "PROCESS_CREATE_THREAD"),
    (0x0004, "PROCESS_SET_SESSIONID"),
    (0x0008, "PROCESS_VM_OPERATION"),
    (0x0010, "PROCESS_VM_READ"),
    (0x0020, "PROCESS_VM_WRITE"),
    (0x0040, "PROCESS_DUP_HANDLE"),
    (0x0080, "PROCESS_CREATE_PROCESS"),
    (0x0100, "PROCESS_SET_QUOTA"),
    (0x0200, "PROCESS_SET_INFORMATION"),
    (0x0400, "PROCESS_QUERY_INFORMATION"),
    (0x0800, "PROCESS_SUSPEND_RESUME"),
    (0x1000, "PROCESS_QUERY_LIMITED_INFORMATION"),
    (0x2000, "PROCESS_SET_LIMITED_INFORMATION"),
    (0x00010000, "DELETE"),
    (0x00020000, "READ_CONTROL"),
    (0x00040000, "WRITE_DAC"),
    (0x00080000, "WRITE_OWNER"),
    (0x00100000, "SYNCHRONIZE"),
]

_MEMORY_READ_BITS = 0x0010


def _decode_access(value):
    if not value:
        return value
    try:
        mask = int(str(value), 16)
    except (TypeError, ValueError):
        return value
    if mask == 0x1FFFFF:
        return f"{value} (PROCESS_ALL_ACCESS)"

    noms, reste = [], mask
    for bit, nom in _ACCESS_RIGHTS:
        if mask & bit:
            noms.append(nom)
            reste &= ~bit
    if reste:
        noms.append(f"+0x{reste:x} non décodé")
    return f"{value} ({'|'.join(noms)})" if noms else value


def _access_mask(value):
    try:
        return int(str(value or "0").split()[0], 16)
    except (TypeError, ValueError, IndexError):
        return 0


def _access_rank(event):
    mask = _access_mask(event.get("granted_access"))
    return (1 if mask & _MEMORY_READ_BITS else 0, mask)


def normalize_alert(alert_id: str, src: dict, client_id: str) -> NormalizedAlert:
    rule_name = (
        src.get("kibana.alert.rule.name")
        or src.get("kibana", {}).get("alert", {}).get("rule", {}).get("name")
        or "règle inconnue"
    )

    severity_raw = (
        src.get("kibana.alert.severity")
        or src.get("kibana", {}).get("alert", {}).get("severity")
        or "medium"
    )

    ts_raw = src.get("@timestamp")
    try:
        ts = datetime.fromisoformat(str(ts_raw).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        ts = datetime.now(timezone.utc)

    entities = {
        "host": src.get("host", {}).get("name"),
        "user": src.get("user", {}).get("name"),
        "process": src.get("process", {}).get("name"),
        "source_ip": src.get("source", {}).get("ip"),
        "destination_ip": src.get("destination", {}).get("ip"),
    }
    entities = {k: v for k, v in entities.items() if v}

    return NormalizedAlert(
        source_id=alert_id,
        client_id=client_id,
        rule_name=rule_name,
        severity=SEVERITY_MAP.get(str(severity_raw).lower(), "medium"),
        timestamp=ts,
        entities=entities,
        raw=src,
    )


def summarize_event(src: dict) -> dict:
    wlog = (
        src.get("winlog", {}).get("event_data", {})
        if isinstance(src.get("winlog"), dict)
        else {}
    )
    proc = src.get("process", {}) if isinstance(src.get("process"), dict) else {}
    parent = proc.get("parent", {}) if isinstance(proc.get("parent"), dict) else {}

    base = {
        k: v
        for k, v in {
            "event_code": src.get("event", {}).get("code"),
            "process": proc.get("name") or wlog.get("Image"),
            "source_process": wlog.get("SourceImage"),
            "command_line": proc.get("command_line") or wlog.get("CommandLine"),
            "parent": parent.get("name") or wlog.get("ParentImage"),
            "target_process": wlog.get("TargetImage"),
            "target_filename": wlog.get("TargetFilename"),
            "granted_access": _decode_access(wlog.get("GrantedAccess")),
            "memory_read": (
                "OUI — lecture de la mémoire du processus cible"
                if _access_mask(wlog.get("GrantedAccess")) & _MEMORY_READ_BITS
                else None
            ),
        }.items()
        if v
    }

    if len(base) <= 1 and wlog:
        ignore = {
            "Channel",
            "Provider_Name",
            "SourceName",
            "ProviderGuid",
            "RecordNumber",
            "ExecutionProcessID",
            "ThreadID",
        }
        for k, v in wlog.items():
            if v and k not in ignore and len(base) < 8:
                base[k] = str(v)[:200]
    return base


class ElasticSIEMAdapter(SIEMAdapter):
    def __init__(
        self,
        url: str,
        username: str,
        password: str,
        client_id: str,
        max_alerts: int = 200,
    ) -> None:
        self._client_id = client_id
        self._max_alerts = max_alerts
        self._es = Elasticsearch(url, basic_auth=(username, password))

    def health_check(self) -> bool:
        try:
            return bool(self._es.ping())
        except Exception:
            return False

    def fetch_alerts(self, since: datetime) -> list[NormalizedAlert]:
        query = {
            "bool": {
                "filter": [
                    {"range": {"@timestamp": {"gte": since.isoformat()}}},
                    {
                        "bool": {
                            "must_not": [
                                {
                                    "term": {
                                        "kibana.alert.building_block_type": "default"
                                    }
                                }
                            ]
                        }
                    },
                ]
            }
        }

        try:
            resp = self._es.search(
                index=DETECTION_ALERTS_INDEX,
                query=query,
                size=self._max_alerts,
                sort=[{"@timestamp": {"order": "asc"}}],
            )
        except Exception as exc:
            print(f"[ElasticSIEMAdapter] erreur fetch_alerts : {exc}")
            return []

        alerts: list[NormalizedAlert] = []
        for hit in resp.get("hits", {}).get("hits", []):
            src = hit.get("_source", {})
            alerts.append(self._normalize(hit.get("_id", ""), src))
        return alerts

    def _normalize(self, alert_id: str, src: dict) -> NormalizedAlert:
        return normalize_alert(alert_id, src, self._client_id)

    def get_entity_history(
        self, entity_type: str, value: str, hours: int | None = None
    ) -> EntityHistory:
        from datetime import timedelta

        if entity_type not in ("host", "user") or not value:
            return EntityHistory()
        field = "host.name" if entity_type == "host" else "user.name"

        filters = [{"term": {field: value.lower()}}]
        if hours:
            since = datetime.now(timezone.utc) - timedelta(hours=min(int(hours), 168))
            filters.append({"range": {"@timestamp": {"gte": since.isoformat()}}})

        try:
            resp = self._es.search(
                index=EVENTS_INDEX,
                query={"bool": {"filter": filters}},
                size=0,
                aggs={
                    "par_event": {"terms": {"field": "event.code", "size": 8}},
                    "par_process": {"terms": {"field": "process.name", "size": 8}},
                },
            )
        except Exception:
            return EntityHistory()
        return EntityHistory(
            total_events=resp["hits"]["total"]["value"],
            event_codes=[
                (b["key"], b["doc_count"])
                for b in resp["aggregations"]["par_event"]["buckets"]
            ],
            processes=[
                (b["key"], b["doc_count"])
                for b in resp["aggregations"]["par_process"]["buckets"]
                if b["key"]
            ],
        )

    def correlate_by_entity(
        self, entity_type: str, value: str, hours: int | None = None
    ) -> EntityHistory:
        from datetime import timedelta

        if entity_type not in ("host", "user") or not value:
            return EntityHistory()
        field = "host.name" if entity_type == "host" else "user.name"
        cross_field = "user.name" if entity_type == "host" else "host.name"

        filters = [{"term": {field: value.lower()}}]
        if hours:
            since = datetime.now(timezone.utc) - timedelta(hours=min(int(hours), 168))
            filters.append({"range": {"@timestamp": {"gte": since.isoformat()}}})

        try:
            resp = self._es.search(
                index=EVENTS_INDEX,
                query={"bool": {"filter": filters}},
                size=0,
                aggs={"croises": {"terms": {"field": cross_field, "size": 10}}},
            )
        except Exception:
            return EntityHistory()
        return EntityHistory(
            correlated=[
                (b["key"], b["doc_count"])
                for b in resp["aggregations"]["croises"]["buckets"]
                if b["key"]
            ],
        )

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
        from datetime import timedelta

        if entity_type not in ("host", "user") or not value:
            return []
        field = "host.name" if entity_type == "host" else "user.name"
        limit = min(int(limit or 10), 25)

        filters = [
            {"term": {field: value.lower()}},
        ]
        if hours:
            since = datetime.now(timezone.utc) - timedelta(hours=int(hours))
            filters.append({"range": {"@timestamp": {"gte": since.isoformat()}}})

        if event_code:
            filters.append({"term": {"event.code": str(event_code)}})
        if target_process:
            filters.append(
                {"wildcard": {"winlog.event_data.TargetImage": f"*{target_process}*"}}
            )
        if source_process:
            filters.append(
                {
                    "bool": {
                        "should": [
                            {
                                "wildcard": {
                                    "winlog.event_data.SourceImage": f"*{source_process}*"
                                }
                            },
                            {
                                "wildcard": {
                                    "winlog.event_data.Image": f"*{source_process}*"
                                }
                            },
                        ],
                        "minimum_should_match": 1,
                    }
                }
            )
        if parent_process:
            filters.append(
                {"wildcard": {"winlog.event_data.ParentImage": f"*{parent_process}*"}}
            )

        try:
            resp = self._es.search(
                index=EVENTS_INDEX,
                query={"bool": {"filter": filters}},
                size=min(limit * 5, 100),
                sort=[
                    {
                        "winlog.event_data.GrantedAccess": {
                            "order": "desc",
                            "unmapped_type": "keyword",
                        }
                    },
                    {"@timestamp": {"order": "desc"}},
                ],
            )
        except Exception:
            return []

        events = [
            summarize_event(hit.get("_source", {}))
            for hit in resp.get("hits", {}).get("hits", [])
        ]

        events.sort(key=_access_rank, reverse=True)
        return events[:limit]
