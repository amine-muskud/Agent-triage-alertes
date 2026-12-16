from __future__ import annotations

from datetime import datetime

COLLECTOR_FIELDS = {
    "SourceModuleType",
    "SourceModuleName",
    "EventReceivedTime",
    "@version",
    "port",
    "host",
    "tags",
    "Keywords",
    "SeverityValue",
    "Severity",
    "OpcodeValue",
    "Opcode",
    "EventType",
    "Version",
    "Task",
    "@timestamp",
}

CATEGORY_MAP = {
    ("Microsoft-Windows-Sysmon/Operational", 1): (["process"], ["start"]),
    ("Microsoft-Windows-Sysmon/Operational", 3): (["network"], ["connection"]),
    ("Microsoft-Windows-Sysmon/Operational", 5): (["process"], ["end"]),
    ("Microsoft-Windows-Sysmon/Operational", 10): (["process"], ["access"]),
    ("Microsoft-Windows-Sysmon/Operational", 11): (["file"], ["creation"]),
    ("Microsoft-Windows-Sysmon/Operational", 12): (["registry"], ["change"]),
    ("Microsoft-Windows-Sysmon/Operational", 13): (["registry"], ["change"]),
    ("Security", 4624): (["authentication"], ["start"]),
    ("Security", 4625): (["authentication"], ["start"]),
    ("Security", 4688): (["process"], ["start"]),
    ("Security", 4697): (["configuration"], ["change"]),
    ("System", 7045): (["configuration"], ["change"]),
}

INDEX_TEMPLATE = {
    "index_patterns": ["winlogbeat-securitydatasets*"],
    "priority": 500,
    "template": {
        "settings": {"number_of_replicas": 0},
        "mappings": {
            "dynamic_templates": [
                {
                    "strings_as_keyword": {
                        "match_mapping_type": "string",
                        "mapping": {"type": "keyword", "ignore_above": 2048},
                    }
                }
            ],
            "properties": {
                "@timestamp": {"type": "date"},
                "message": {"type": "text"},
                "source": {
                    "properties": {"ip": {"type": "ip"}, "port": {"type": "long"}}
                },
                "destination": {
                    "properties": {"ip": {"type": "ip"}, "port": {"type": "long"}}
                },
            },
        },
    },
}


def basename(path: str | None) -> str | None:
    if not path:
        return None
    return str(path).replace("/", "\\").split("\\")[-1]


def parse_ts(raw: dict) -> datetime | None:
    ts = raw.get("@timestamp")
    if not ts:
        return None
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return None


def clean(obj):
    if isinstance(obj, dict):
        out = {k: clean(v) for k, v in obj.items()}
        return {k: v for k, v in out.items() if v not in (None, {}, [], "")}
    return obj


def to_ecs(raw: dict, ts: datetime) -> dict:
    channel = raw.get("Channel", "")
    event_id = raw.get("EventID")

    doc: dict = {
        "@timestamp": ts.isoformat(),
        "message": raw.get("Message"),
        "host": {
            "name": (raw.get("Hostname") or "").lower() or None,
            "os": {"type": "windows", "family": "windows", "platform": "windows"},
        },
        "event": {
            "kind": "event",
            "code": str(event_id) if event_id is not None else None,
            "action": raw.get("Category"),
            "provider": raw.get("SourceName"),
            "module": "windows",
            "ingested": ts.isoformat(),
        },
        "winlog": {
            "channel": channel,
            "event_id": str(event_id) if event_id is not None else None,
            "provider_name": raw.get("SourceName"),
            "computer_name": raw.get("Hostname"),
            "record_id": raw.get("RecordNumber"),
            "event_data": {
                k: v
                for k, v in raw.items()
                if k not in COLLECTOR_FIELDS and v not in (None, "-", "")
            },
        },
    }

    try:
        cat = CATEGORY_MAP.get((channel, int(event_id)))
    except (TypeError, ValueError):
        cat = None
    if cat:
        doc["event"]["category"], doc["event"]["type"] = cat

    image = raw.get("Image") or raw.get("NewProcessName")
    if image:
        cmdline = raw.get("CommandLine")
        doc["process"] = {
            "executable": image,
            "name": basename(image),
            "command_line": cmdline,
            "args": cmdline.split() if cmdline else None,
            "pid": raw.get("ProcessId"),
            "entity_id": raw.get("ProcessGuid"),
            "pe": {"original_file_name": raw.get("OriginalFileName")},
        }
        parent = raw.get("ParentImage")
        if parent:
            doc["process"]["parent"] = {
                "executable": parent,
                "name": basename(parent),
                "command_line": raw.get("ParentCommandLine"),
                "entity_id": raw.get("ParentProcessGuid"),
            }

    account = raw.get("AccountName") or raw.get("User") or raw.get("SubjectUserName")
    if account:
        account = str(account)
        if "\\" in account:
            dom, _, account = account.partition("\\")
            doc["user"] = {"name": account, "domain": raw.get("Domain") or dom}
        else:
            doc["user"] = {"name": account, "domain": raw.get("Domain")}

    if raw.get("SourceIp"):
        doc["source"] = {"ip": raw["SourceIp"], "port": raw.get("SourcePort")}
    if raw.get("DestinationIp"):
        doc["destination"] = {
            "ip": raw["DestinationIp"],
            "port": raw.get("DestinationPort"),
        }

    if raw.get("ServiceName"):
        doc["service"] = {"name": raw["ServiceName"]}
    if raw.get("TargetFilename"):
        doc["file"] = {
            "path": raw["TargetFilename"],
            "name": basename(raw["TargetFilename"]),
        }
    if raw.get("TargetObject"):
        doc["registry"] = {"path": raw["TargetObject"]}

    if raw.get("TargetObject"):
        details = raw.get("Details")
        doc.setdefault("registry", {})
        doc["registry"]["path"] = raw["TargetObject"]
        doc["registry"]["key"] = raw["TargetObject"]
        if details:
            doc["registry"]["data"] = {"strings": [str(details)]}

    hashes = raw.get("Hashes") or raw.get("Hash")
    if hashes:
        h = {}
        for part in str(hashes).split(","):
            if "=" in part:
                algo, _, val = part.partition("=")
                h[algo.strip().lower()] = val.strip()
        if h:
            doc.setdefault("process", {})
            doc["process"].setdefault("hash", {})
            doc["process"]["hash"].update(h)

    if raw.get("ImageLoaded"):
        doc["dll"] = {
            "path": raw["ImageLoaded"],
            "name": basename(raw["ImageLoaded"]),
        }

    if raw.get("QueryName"):
        doc["dns"] = {"question": {"name": raw["QueryName"]}}

    doc.setdefault("ecs", {"version": "8.11.0"})
    doc["event"].setdefault("dataset", "windows.sysmon_operational")

    return doc
