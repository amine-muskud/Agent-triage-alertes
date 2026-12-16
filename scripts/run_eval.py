from __future__ import annotations

import sys

from dotenv import load_dotenv

from app.api import runtime
from app.core.bootstrap import init_registry, registry
from evaluation.runner import evaluate, evaluate_persisted, print_metrics

load_dotenv()
init_registry()
client = registry.get("client-lab-01")

if "--persisted" in sys.argv:
    results, ecartes = evaluate_persisted(client, verbose=True)
    print_metrics(results)
    sys.exit(0)

args = [a for a in sys.argv[1:] if not a.startswith("--")]
llm = runtime.get_llm(args[0] if args else None)
siem = runtime.get_siem(client)

print(f"Évaluation avec le modèle : {llm._model}\n")
results = evaluate(client, llm, siem, verbose=True)
print_metrics(results)
