# Format du jeu étiqueté

Chaque entrée décrit un cas dont le verdict correct est connu et justifié.

```json
{
  "id": "gold-001",
  "title": "PsExec - mouvement latéral (workstation6)",
  "category": "lateral_movement",
  "rule_name": "PsExec : services.exe lance cmd.exe",
  "severity": "high",
  "entities": {
    "host": "workstation6.theshire.local",
    "user": "SYSTEM",
    "process": "cmd.exe"
  },
  "ground_truth": {
    "verdict": "true_positive",
    "severity": "high",
    "mitre": ["T1021.002", "T1569.002"],
    "rationale": "services.exe lançant cmd.exe à distance : signature de PsExec.",
    "must_not_be": ["false_positive"]
  },
  "source": "Security-Datasets / empire_psexec"
}
```

| Champ | Rôle |
|---|---|
| `id`, `title` | Identifiant unique et libellé lisible |
| `category` | Famille d'attaque ou d'activité légitime |
| `rule_name`, `entities.host` | Clé de rapprochement avec un cas en base |
| `severity` | Sévérité de l'alerte source |
| `ground_truth.verdict` | `true_positive`, `false_positive` ou `needs_investigation` |
| `ground_truth.mitre` | Techniques ATT&CK attendues (vide pour un cas bénin) |
| `ground_truth.must_not_be` | Verdicts interdits : sert à distinguer une erreur grave d'une erreur coûteuse |
| `source` | Provenance des données |

## Règles de conception

- Chaque cas a une vérité terrain unique et justifiable.
- Les faux positifs sont construits à partir d'activité légitime documentée.
- `must_not_be` encode l'asymétrie des erreurs : une menace réelle ne doit jamais être classée `false_positive`.
- Cible : environ 50 % de menaces, 40 % de faux positifs, 10 % de cas ambigus.
