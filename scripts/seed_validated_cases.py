from dotenv import load_dotenv

from app.adapters.embeddings.local_adapter import LocalEmbeddingAdapter
from app.core.bootstrap import init_registry, registry
from app.storage.repository import AlertRepository

load_dotenv()

init_registry()
client = registry.get("client-lab-01")
repo = AlertRepository(client)
emb = LocalEmbeddingAdapter()

precedents = [
    (
        "Règle: LSASS Access | source_process=powershell.exe | target_process=lsass.exe | granted_access=0x1010",
        "true_positive",
        "critical",
        ["T1003.001"],
        "Dump Mimikatz confirmé par l'analyste.",
    ),
    (
        "Règle: PsExec | source_process=services.exe | process_name=cmd.exe | powershell encodé",
        "true_positive",
        "high",
        ["T1021.002"],
        "Mouvement latéral avéré.",
    ),
    (
        "Règle: whoami execution | process_name=whoami.exe | admin legitime",
        "false_positive",
        "low",
        [],
        "Activité d'admin normale, classé bénin.",
    ),
]

print("=== Ajout de précédents validés (simulation analyste) ===")
for summary, verdict, sev, mitre, comment in precedents:
    vec = emb.embed(summary)
    mid = repo.store_case_memory(
        summary=summary, embedding=vec, verdict=verdict, severity=sev, mitre=mitre
    )
    repo.record_human_feedback(
        memory_id=mid, validated=True, human_verdict=verdict, comment=comment
    )
    print(f"  ✓ [{verdict}] validé : {summary[:50]}...")

validated = repo.search_similar_cases(emb.embed("test"), limit=100, validated_only=True)
print(
    f"\n{len(validated)} cas validés par un humain en mémoire (utilisables pour le few-shot)"
)
