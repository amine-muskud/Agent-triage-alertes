from __future__ import annotations

import statistics
import sys

from dotenv import load_dotenv

from app.api import runtime
from app.core.bootstrap import init_registry, registry
from evaluation.runner import evaluate

load_dotenv()

N_RUNS = int(sys.argv[1]) if len(sys.argv) > 1 else 3
MODELS = sys.argv[2:] or [runtime.default_model()]

init_registry()
client = registry.get("client-lab-01")
siem = runtime.get_siem(client)


def score_run(results) -> dict:
    n = len(results)
    if n == 0:
        return {}
    return {
        "accuracy": sum(1 for r in results if r.correct) / n,
        "faux_neg_graves": sum(1 for r in results if r.grave_error),
        "faux_pos_couteux": sum(1 for r in results if r.costly_error),
    }


summary = {}
for model in MODELS:
    print(f"\n{'=' * 60}\n MODÈLE : {model}  ({N_RUNS} runs)\n{'=' * 60}")
    accs, fng, fpc = [], [], []
    failed = False
    for run in range(1, N_RUNS + 1):
        try:
            llm = runtime.get_llm(model)
            results = evaluate(client, llm, siem, verbose=False)
            s = score_run(results)
            if not s:
                print(f"  Run {run}: aucun cas évalué")
                continue
            accs.append(s["accuracy"])
            fng.append(s["faux_neg_graves"])
            fpc.append(s["faux_pos_couteux"])
            print(
                f"  Run {run}: exactitude {s['accuracy']:.0%}  "
                f"| faux nég graves {s['faux_neg_graves']}  "
                f"| faux pos coûteux {s['faux_pos_couteux']}"
            )
        except Exception as e:
            print(f"  Run {run}: ÉCHEC ({type(e).__name__}: {str(e)[:80]})")
            failed = True
            break
    if accs:
        summary[model] = {
            "acc_moy": statistics.mean(accs),
            "acc_min": min(accs),
            "acc_max": max(accs),
            "fng_moy": statistics.mean(fng),
            "fpc_moy": statistics.mean(fpc),
            "runs": len(accs),
            "partiel": failed,
        }

print(f"\n\n{'=' * 70}\n TABLEAU COMPARATIF (moyennes sur {N_RUNS} runs)\n{'=' * 70}")
print(f"{'Modèle':<28} {'Exactitude':>18} {'FN grave':>10} {'FP coût':>9}")
print("-" * 70)
for model, s in summary.items():
    flag = " ⚠partiel" if s.get("partiel") else ""
    acc = f"{s['acc_moy']:.0%} ({s['acc_min']:.0%}-{s['acc_max']:.0%})"
    print(f"{model:<28} {acc:>18} {s['fng_moy']:>10.1f} {s['fpc_moy']:>9.1f}{flag}")
print("-" * 70)
print("FN grave = faux négatifs graves (menaces ratées) — le plus dangereux")
print("FP coût = faux positifs coûteux (fausses alarmes)")
