from dotenv import load_dotenv

from app.core.bootstrap import init_registry, registry
from app.storage.repository import AlertRepository

load_dotenv()

init_registry()
client = registry.get("client-lab-01")

repo = AlertRepository(client)
conn = repo._conn()
try:
    with conn.cursor() as cur:
        cur.execute(
            "TRUNCATE case_memory, audit_log, verdicts, cases, alerts RESTART IDENTITY"
        )
    conn.commit()
    print("✓ Données client remises à zéro (alertes, cas, verdicts, audit, mémoire)")
finally:
    conn.close()
