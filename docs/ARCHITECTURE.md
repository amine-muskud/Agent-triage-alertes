# Architecture

Ce document explique **pourquoi** le système est construit ainsi. Chaque choix répond à une contrainte du triage d'alertes de sécurité : volume, coût d'une erreur, données sensibles, besoin de traçabilité.

## 1. Principes directeurs

1. **L'IA est un copilote, jamais un pilote.** L'agent enquête, montre tout son raisonnement et propose. Il n'agit jamais : aucun accès en écriture au SIEM, aucune remédiation automatique. L'analyste valide ou corrige chaque verdict.
2. **Interchangeabilité.** Tout fournisseur externe (SIEM, LLM, embeddings) est derrière une interface abstraite. Passer d'une API cloud à un modèle hébergé sur site est un changement de configuration.
3. **Le modèle propose, la règle dispose.** Là où une erreur coûte cher, une règle déterministe reprend la main sur le modèle.
4. **Tout est tracé.** Chaque verdict porte le modèle qui l'a produit, la version et l'empreinte du prompt, la trace complète de l'enquête ; les événements de sécurité vont dans un journal append-only.

## 2. Vue d'ensemble

```
app/
├── adapters/       interfaces + implémentations
│   ├── siem/       base, elastic_adapter, replay_adapter, factory
│   ├── llm/        base, groq_adapter, openai_compat_adapter, catalogue
│   └── embeddings/ base, local_adapter (sentence-transformers, CPU)
├── core/           configuration, registre des clients, amorçage
├── ingestion/      collecteur + empreinte de déduplication
├── analysis/       agent ReAct, outils, prompts, garde-fous, dialogue, enrichissement RAG
├── storage/        repository (point de passage unique), schéma, bus d'événements
├── worker/         consommation de la file, persistance, audit
└── api/            routes REST, SSE, état des runs et du collecteur
```

**Monolithe modulaire** plutôt que microservices : un seul déploiement, une surface d'audit réduite, aucun réseau inter-services à sécuriser. Les interfaces permettent d'extraire un module plus tard si un besoin réel apparaît.

## 3. Pipeline

### Étage 0 — Collecte et déduplication (sans LLM)

- **Collecte en pull** (`app/ingestion/collector.py`) : interrogation périodique du SIEM depuis la dernière alerte connue, rattrapage sur 30 jours au premier passage. Un SIEM qui ne renvoie rien est interrogé par `health_check()` pour distinguer « calme » de « injoignable ». Après 10 échecs consécutifs, la boucle s'arrête d'elle-même (coupe-circuit).
- **Empreinte** (`app/ingestion/fingerprint.py`) : `sha256(client | règle | entités clés)`. Les entités retenues dépendent du type de règle — un vol d'identifiants se regroupe par hôte et utilisateur, une exécution PsExec par hôte, utilisateur et processus. L'horodatage n'entre jamais dans l'empreinte.
- **Agréger, jamais ignorer** : une alerte déjà vue s'attache à son cas et incrémente un compteur ; chaque occurrence reste consultable. Sur le jeu de démo, 19 alertes donnent 10 cas.

### Étage 1 — File de travail

La file est une table PostgreSQL consommée avec `SELECT … FOR UPDATE SKIP LOCKED` : plusieurs workers peuvent la vider en parallèle sans broker externe. Les cas critiques passent en tête. Un cas resté `analyzing` après une interruption est remis en file au redémarrage.

### Étage 2 — Enquête agentique

`app/analysis/agent.py` implémente une boucle ReAct :

```
contexte du cas (assaini) + catalogue d'outils
        │
        ▼
 ┌─► LLM : { thought, action: "tool", tool, params, open_questions }
 │      │
 │      ▼
 │   outil paramétré → requête construite par l'adaptateur → observation
 │      │
 └──────┘   … jusqu'à  { action: "conclude", verdict, confidence, severity, mitre, … }
```

- **Arrêt par convergence** : le modèle conclut quand il n'a plus de question ouverte significative. La confiance auto-déclarée n'est qu'un signal secondaire, car elle est mal calibrée sur les LLM.
- **Coupe-circuits** : 20 itérations, 60 000 jetons par enquête, 2 048 jetons par étape. Au-delà, verdict forcé `needs_investigation` et revue humaine.
- **Historique borné** : au-delà de 24 000 caractères, les blocs `<think>` des tours passés sont retirés, puis les résultats d'outils les plus anciens sont raccourcis (les deux derniers restent intacts). La requête envoyée au modèle reste ainsi compatible avec les modèles à faible plafond de jetons par minute.
- **Anti-entêtement** : un appel d'outil identique répété est refusé avec une consigne de changer d'angle ; un outil inconnu renvoie la liste des outils valides.
- **Parseur robuste** : retire les blocs `<think>` des modèles à raisonnement, tolère les blocs de code Markdown, relance le modèle avec une consigne explicite si la réponse n'est pas un JSON valide.

### Les outils

| Outil | Rôle |
|---|---|
| `query_entity_history` | Volume d'activité d'un hôte ou d'un utilisateur, codes d'événements et processus les plus fréquents |
| `correlate_by_entity` | Entités croisées : quels utilisateurs sur cet hôte, quels hôtes pour cet utilisateur |
| `inspect_raw_events` | Événements détaillés filtrables par code, processus source, cible ou parent — triés pour faire remonter les accès les plus suspects |

**Règle absolue : outils paramétrés, jamais de requête brute.** Le modèle fournit des paramètres ; l'adaptateur construit la requête, force le filtre client et borne les volumes (25 événements détaillés au plus, fenêtres d'agrégation plafonnées à 7 jours). Le modèle ne peut ni écrire ni sortir de son périmètre.

**Leçon centrale du projet** : l'outil d'inspection triait initialement par date. Sur un dump LSASS, l'accès malveillant `powershell.exe → lsass.exe` (droits `0x1010`, lecture mémoire) était noyé parmi des milliers d'accès légitimes `svchost.exe → lsass.exe` (`0x1000`). L'outil ne montrait pas non plus le processus source. La correction est générique — exposer le processus source, décoder le masque de droits, trier par niveau d'accès décroissant — et a suffi à transformer un faux négatif en détection à 95 % de confiance, sans changer de modèle.

### Étage 3 — Verdict et garde-fous

Le verdict brut passe par la validation de sortie puis par la règle anti-faux-négatif avant d'être persisté (détail dans [SECURITY.md](SECURITY.md)). Le worker écrit ensuite dans le journal d'audit : verdict, injection détectée, override de sécurité, anomalies de sortie — chacun avec le modèle, la version et l'empreinte du prompt.

## 4. Mémoire et apprentissage sans réentraînement

- **Mémoire de cas** (`case_memory`, pgvector) : résumé textuel du cas, embedding 384 dimensions (`paraphrase-multilingual-MiniLM-L12-v2`, calculé localement sur CPU), verdict de l'IA **et** verdict humain, stockés séparément pour mesurer l'accord IA/analyste dans le temps.
- **Few-shot adaptatif** : à chaque enquête, les 3 précédents les plus proches (similarité ≥ 0,5), **uniquement s'ils ont été validés par un humain**, sont injectés comme contexte indicatif avec une consigne explicite de ne pas copier leur verdict.
- **Recherche exacte** plutôt qu'un index approximatif : plus précise à faible volume ; un index HNSW est la suite logique à grande échelle.

## 5. Isolation des données

- **Un schéma PostgreSQL par client**, créé automatiquement au démarrage ; le repository est le point de passage unique et toute lecture est liée à un client.
- **Le contexte client est hors de portée du LLM** : il est injecté par le système dans chaque appel d'outil, jamais fourni par le modèle.
- **Embeddings locaux** : aucune donnée de cas ne part vers un service tiers pour la vectorisation. Avec un LLM servi sur site (Ollama, vLLM via l'adaptateur compatible OpenAI), plus rien ne sort.

## 6. Temps réel

Le worker publie chaque étape via `pg_notify` sur un canal propre au schéma du client ; l'API écoute (`LISTEN`) et relaie au navigateur en **Server-Sent Events**. SSE plutôt que WebSocket : le besoin est unidirectionnel, la reconnexion est native, et les actions de l'analyste passent par des requêtes REST classiques. Aucune brique supplémentaire (Redis, broker) n'est nécessaire.

Le pilotage des runs et du collecteur (`app/api/runtime.py`) est protégé par un verrou dédié : six démarrages simultanés donnent un seul run accepté et cinq refus, sans fil orphelin.

## 7. LLM

- **Deux adaptateurs** : Groq (API cloud, palier gratuit) et un adaptateur générique compatible OpenAI (Ollama, vLLM, LM Studio…), sélectionnés par `LLM_PROVIDER`.
- **Erreurs de quota classées en trois familles** (adaptateur Groq) :
  - pic de jetons par minute → attente progressive (8, 16, 24 s) puis nouvel essai ;
  - quota journalier épuisé → bascule immédiate sur un modèle de repli, pour cet appel seulement ;
  - requête trop grosse pour le modèle (413) → aucune attente ne peut aider : essai sur le repli puis échec immédiat avec une cause lisible. Temps avant abandon : 50,2 s → 0,9 s.
- **Catalogue filtré par capacités** : sur 13 modèles actifs du fournisseur, 6 sont réellement utilisables pour une enquête (texte en entrée et en sortie, mode JSON, fenêtre de contexte d'au moins 32 768 jetons) ; le plafond de jetons par minute de chacun est mesuré et affiché, car il décide de la longueur d'enquête possible (70 000 pour certains modèles contre 8 000 pour d'autres). L'analyste choisit le modèle au lancement ou à la relance d'un cas, et le modèle réellement utilisé est tracé sur chaque verdict.

## 8. Mode démonstration

`ReplaySIEMAdapter` implémente la même interface que l'adaptateur Elastic à partir de fichiers locaux (`demo/data/`) :

- 11 543 événements Sysmon/Windows issus de trois jeux publics OTRF Security-Datasets, convertis au format ECS, plus 3 événements synthétiques pour le cas d'injection de prompt ;
- 19 alertes générées par 5 règles de détection écrites pour la démo ;
- horodatages recalés à l'exécution pour que les attaques paraissent récentes ;
- mêmes fonctions de normalisation et de résumé d'événements que l'adaptateur Elastic, donc mêmes observations pour l'agent.

`scripts/build_demo_dataset.py` reconstruit ces fichiers depuis les archives publiques. Le profil Docker `elastic` permet de travailler sur un vrai Elasticsearch/Kibana avec `scripts/ingest_dataset.py`.

## 9. Positionnement : agent autonome ou orchestration déterministe

Deux familles d'architecture existent pour automatiser le triage :

| Critère | Orchestration par graphe (le LLM remplit des cases) | Agent ReAct (le LLM conduit l'enquête) |
|---|---|---|
| Reproductibilité | Forte | Faible — constatée sur ce projet |
| Résistance à l'hallucination | Forte | Moindre |
| Adaptation à l'imprévu | Limitée au graphe dessiné | Native |
| Effort de conception | Élevé | Faible |

Ce projet retient une **architecture hybride** : l'agent garde sa liberté d'enquête là où elle apporte de la valeur, mais le déterministe est imposé là où le risque l'exige — outils paramétrés, sortie structurée validée, règle anti-faux-négatif, décision humaine. Prochaine étape naturelle : encadrer certaines phases d'enquête par des chemins semi-structurés.
