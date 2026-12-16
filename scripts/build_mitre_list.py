from __future__ import annotations

import json
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "app" / "analysis" / "data" / "mitre_attack.json"
SOURCE = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"


def _load(source: str) -> dict:
    if source.startswith("http"):
        with urllib.request.urlopen(source, timeout=120) as resp:
            return json.load(resp)
    return json.loads(Path(source).read_text(encoding="utf-8"))


def extract(bundle: dict) -> tuple[str, list[str]]:
    version = ""
    ids = set()
    for obj in bundle.get("objects", []):
        if obj.get("type") == "x-mitre-collection":
            version = obj.get("x_mitre_version", version)
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                ids.add(ref["external_id"])
    return version, sorted(ids)


def main() -> int:
    source = sys.argv[1] if len(sys.argv) > 1 else SOURCE
    version, ids = extract(_load(source))
    OUT.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "source": "MITRE ATT&CK Enterprise (https://github.com/mitre-attack/attack-stix-data)",
        "version": version,
        "count": len(ids),
        "techniques": ids,
    }
    OUT.write_text(json.dumps(payload, indent=1) + "\n", encoding="utf-8")
    print(
        f"ATT&CK {version} : {len(ids)} techniques actives écrites dans {OUT.relative_to(ROOT)}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
