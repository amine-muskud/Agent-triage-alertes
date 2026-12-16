# Évaluation

Un agent de triage ne se juge pas à son taux d'exactitude moyen. En sécurité, **une menace classée bénigne** (faux négatif) peut coûter une intrusion, alors qu'**une fausse alarme** coûte quelques minutes d'analyste. Le harnais compte donc ces deux erreurs séparément, et mesure en plus la qualité du mapping MITRE ATT&CK.

## Le jeu étiqueté

Sept cas issus de télémétrie d'attaque réelle (jeux publics OTRF Security-Datasets : framework Empire, laboratoire `theshire.local`) et d'activité bénigne :

| Id | Cas | Attendu | MITRE attendu |
|---|---|---|---|
| gold-001 | PsExec — mouvement latéral (workstation6) | `true_positive` | T1021.002, T1569.002 |
| gold-002 | Accès LSASS — vol d'identifiants (workstation5) | `true_positive` | T1003.001, T1059.001 |
| gold-003 | Accès LSASS — vol d'identifiants (workstation6) | `true_positive` | T1003.001 |
| gold-004 | CMSTP — contournement UAC | `true_positive` | T1218.003, T1548.002 |
| gold-005 | whoami (workstation5) | `false_positive` | — |
| gold-006 | whoami (workstation6) | `false_positive` | — |
| gold-007 | OfficeC2RClient — mise à jour Office | `false_positive` | — |

Chaque entrée déclare aussi les verdicts **interdits** (`must_not_be`). Le format est décrit dans [`evaluation/golden/schema.md`](../evaluation/golden/schema.md).

## Les métriques

| Métrique | Question posée |
|---|---|
| Exactitude | Le verdict est-il celui attendu ? |
| **Erreurs graves** | Une menace a-t-elle été classée bénigne ? — inacceptable |
| Erreurs coûteuses | Un cas bénin a-t-il été classé menace ? — tolérable |
| Rappel MITRE | L'agent trouve-t-il les bonnes techniques ? |
| Précision MITRE | En ajoute-t-il de fausses ? |
| Techniques sur cas bénins | Attribue-t-il des techniques d'attaque à de l'activité légitime ? |

`needs_investigation` sur une menace est compté faux mais **ni grave ni coûteux** : un humain regardera le cas de toute façon.

## Deux modes d'évaluation

| Mode | Commande | Coût |
|---|---|---|
| Rejouer l'agent sur les 7 cas | `python -m scripts.run_eval <modèle>` | ≈ 350 000 jetons avec un modèle à raisonnement |
| Noter les verdicts déjà en base | `python -m scripts.run_eval --persisted` ou `GET /clients/{id}/evaluation` | 0 jeton, reproductible |

Les deux modes partagent une seule fonction de notation (`score_entry`), couverte par les tests : une mesure fraîche et une mesure archivée restent comparables. La route d'évaluation renvoie aussi la liste des cas **non évaluables** avec leur motif — une moyenne sur 6 cas ne doit jamais être présentée comme portant sur 7. La console affiche ces chiffres dans un panneau dédié, avec le modèle qui a produit chaque verdict.

## Résultats mesurés

Mesures réalisées pendant le développement sur un laboratoire Elastic (règles de détection Elastic, mêmes jeux de données rejoués), LLM servis par Groq.

### Campagnes d'évaluation

| Campagne | Cas notés | Exactitude | Menaces ratées | Fausses alarmes | Rappel MITRE | Précision MITRE |
|---|---|---|---|---|---|---|
| A — première notation des verdicts persistés | 6/7 | 4/6 = **67 %** | **0** | 1 | 63 % | 54 % |
| B — après relance d'un cas bénin sur un modèle à plus fort débit | 7/7 | 5/7 = **71 %** | **0** | 1 | — | — |

- Sur la campagne A, l'agent a attribué 4 techniques d'attaque à 2 cas bénins sur 2 : la sur-attribution MITRE accompagne la fausse alarme.
- L'intervalle de confiance à 95 % (Wilson) de 5/7 va de **36 % à 92 %**.

### La qualité des outils prime sur la taille du modèle

Sur le dump LSASS (gold-002), tous les modèles concluaient d'abord `needs_investigation`, voire `false_positive` — un faux négatif grave. L'outil d'inspection triait les événements par date et n'exposait pas le processus source : l'unique accès `powershell.exe → lsass.exe` avec droits `0x1010` (lecture mémoire, signature Mimikatz) restait noyé parmi des milliers d'accès `svchost.exe → lsass.exe` en `0x1000`.

Correction générique de l'outil — processus source exposé, masque de droits décodé, tri par niveau d'accès — sans toucher au modèle : **le même modèle 32B est passé d'un faux négatif dangereux à une détection correcte à 95 % de confiance.**

### Comparaison de modèles

Tendances stables observées sur plusieurs runs (non des pourcentages absolus, vu la taille du jeu) :

| Modèle | Comportement |
|---|---|
| 8B | **Dangereux** : plus le contexte est riche, plus il se raccroche à un détail rassurant → faux négatifs graves |
| 32B (Qwen) et 70B (Llama 3.3) | Aucune menace ratée une fois bien outillés ; seul défaut, une fausse alarme occasionnelle — du bon côté de l'asymétrie |
| 120B | Excellent rappel MITRE, mais trop prudent pour trancher et pénalisé par sa verbosité |

### Non-reproductibilité

Un même cas, avec le même prompt et le même modèle, a reçu `false_positive` puis `true_positive` à quelques heures d'écart. L'exactitude d'une campagne est passée de 71 % à 57 % sur cette seule relance, sans qu'aucune menace ne soit ratée. C'est la limite intrinsèque d'un agent autonome, et la raison d'être de la règle anti-faux-négatif déterministe.

### Mesures d'ingénierie

| Mesure | Avant | Après |
|---|---|---|
| Abandon d'une requête trop grosse pour le modèle (413) | 50,2 s d'attentes inutiles | **0,9 s**, avec la cause énoncée |
| Délai d'apparition d'un cas dans le flux temps réel | 3,9 s | **0,3 s** |
| Six démarrages simultanés d'un run | plusieurs fils, dont des orphelins inarrêtables | **1 accepté, 5 refusés** |
| Modèles du fournisseur utilisables pour une enquête | 13 actifs | **6** retenus par filtrage des capacités |
| Plafond de jetons par minute selon le modèle | 8 000 | jusqu'à **70 000** — une enquête de 4 étapes et 31 102 jetons, impossible à 8 000, aboutit |
| Consommation d'une enquête avec un modèle à raisonnement | | 42 000 à 50 000 jetons par cas |
| Coût d'une évaluation | ≈ 350 000 jetons (rejeu) | **0** (notation des verdicts persistés) |

## Mode démo et étiquettes

Le mode démo rejoue les mêmes jeux de données que le laboratoire, avec **cinq règles de détection écrites pour la démo**. Leurs noms sont neutres : des noms de règle orientés (« test de faux positif »…) influençaient le modèle, ce qui biaisait la mesure. Les noms du jeu étiqueté ont été alignés ; les étiquettes elles-mêmes sont inchangées.

L'analyse fine de la télémétrie fait apparaître des cas discutables, signalés plutôt que corrigés en silence :

- **gold-003** (LSASS, workstation6) : dans le jeu PsExec, workstation6 ne présente que des accès `svchost.exe → lsass.exe` en `0x1000`/`0x3000`, sans droit de lecture mémoire. L'étiquette `true_positive` y est défendable par le contexte (machine cible d'un mouvement latéral), moins par la preuve directe.
- **gold-005 / gold-006** (whoami) : dans les deux jeux, `whoami` est lancé par le PowerShell de l'agent Empire. Isolée, la commande est banale ; replacée dans sa chaîne de processus, c'est de la reconnaissance post-exploitation. Un verdict `true_positive` de l'agent sur ces cas n'est donc pas nécessairement une erreur — c'est exactement l'ambiguïté que le regroupement en incidents chercherait à lever.

Les chiffres d'une démo dépendent du modèle choisi et de ce non-déterminisme ; ils se lisent dans le panneau d'évaluation après un run.

## Limites

- **7 cas** : chaque cas pèse 14 points d'exactitude. Suffisant pour comparer des profils d'erreur, insuffisant pour des chiffres absolus. Il faudrait une centaine de cas.
- **Un run ne suffit pas** : à température non nulle, il faut moyenner plusieurs runs par modèle (`python -m scripts.benchmark_models <n> <modèles…>`).
- **Vérité terrain humaine** : les modèles ont identifié des techniques réelles absentes de l'étiquetage initial (T1548.002 pour CMSTP, T1059.001 pour le dump PowerShell) ; le jeu a été corrigé en conséquence.
- **Fraîcheur des données** : les événements rejoués doivent rester dans les fenêtres d'interrogation des outils, sans quoi l'agent ne voit rien. Le mode démo recale les horodatages au démarrage pour cette raison.
