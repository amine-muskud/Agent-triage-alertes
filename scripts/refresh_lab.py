from __future__ import annotations

import subprocess
import sys
import zipfile
from pathlib import Path

from scripts.build_demo_dataset import CACHE_DIR, DATASETS, _download


def _extract(dataset: dict) -> Path:
    archive = _download(dataset)
    with zipfile.ZipFile(archive) as zf:
        name = next(n for n in zf.namelist() if n.endswith(".json"))
        target = CACHE_DIR / Path(name).name
        if not target.exists():
            target.write_bytes(zf.read(name))
    return target


def main() -> int:
    for i, dataset in enumerate(DATASETS):
        path = _extract(dataset)
        args = [sys.executable, "-m", "scripts.ingest_dataset", str(path)]
        if i > 0:
            args.append("--append")
        print(f"\n=== Ingestion {i + 1}/{len(DATASETS)} : {path.name} ===")
        subprocess.run(args, check=True)

    print(
        "\nLab rafraîchi. Relancer les règles de détection dans Kibana "
        "(« Run rule manually » sur 24 h) pour régénérer les alertes."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
