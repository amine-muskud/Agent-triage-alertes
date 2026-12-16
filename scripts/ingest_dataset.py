from __future__ import annotations

import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv
from elasticsearch import Elasticsearch, helpers

from scripts.ecs_mapping import INDEX_TEMPLATE, clean, parse_ts, to_ecs

load_dotenv()

ES_URL = os.environ.get("ELASTIC_URL", "http://localhost:9200")
ES_USER = "elastic"
ES_PASSWORD = os.environ["ELASTIC_PASSWORD"]
INDEX = "winlogbeat-securitydatasets"


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage : python scripts/ingest_dataset.py <fichier.json>")
        return 1
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if not args:
        print("Usage : python scripts/ingest_dataset.py <fichier.json> [--append]")
        return 1
    path = Path(args[0])
    if not path.exists():
        print(f"Fichier introuvable : {path}")
        return 1

    lines = [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    print(f"Dataset chargé : {len(lines)} événements")

    parsed = [(raw, parse_ts(raw)) for raw in lines]
    valid = [t for _, t in parsed if t]
    if not valid:
        print("Aucun timestamp exploitable.")
        return 1
    latest = max(valid)
    shift = datetime.now(timezone.utc) - latest
    print(f"Recalage temporel : +{shift.days} jours (dernier événement = maintenant)")

    es = Elasticsearch(ES_URL, basic_auth=(ES_USER, ES_PASSWORD))
    es.indices.put_index_template(name="winlogbeat-securitydatasets", **INDEX_TEMPLATE)
    append = "--append" in sys.argv
    if not append and es.indices.exists(index=INDEX):
        es.indices.delete(index=INDEX)
        print(f"Index '{INDEX}' supprimé — réingestion propre")
    elif append:
        print("Mode append — les événements s'ajoutent à l'index existant")

    def gen():
        for raw, t in parsed:
            new_ts = (t or latest) + shift
            doc = clean(to_ecs(raw, new_ts))
            fingerprint = f"{raw.get('Hostname')}|{raw.get('RecordNumber')}|{raw.get('Channel')}|{raw.get('UtcTime')}"
            doc_id = hashlib.sha1(fingerprint.encode()).hexdigest()
            yield {"_index": INDEX, "_id": doc_id, "_source": doc}

    ok, errors = helpers.bulk(es, gen(), raise_on_error=False, stats_only=False)
    es.indices.refresh(index=INDEX)
    print(f"✓ {ok} événements ingérés dans '{INDEX}'")
    if errors:
        print(f"⚠ {len(errors)} erreurs — premières :")
        for e in errors[:3]:
            print("  ", json.dumps(e)[:300])
    return 0


if __name__ == "__main__":
    sys.exit(main())
