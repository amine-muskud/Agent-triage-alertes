# AI Alert Triage Agent

**Agent IA qui enquête sur les alertes de sécurité d'un SIEM comme le ferait un analyste SOC, puis rend un verdict argumenté — l'humain garde la décision.**

L'agent ne se contente pas de « lire » une alerte : il interroge le SIEM avec des outils paramétrés, suit des pistes, se corrige, et conclut quand il n'a plus de question ouverte. Chaque étape est diffusée en direct à l'analyste, chaque verdict est tracé dans un journal d'audit append-only, et des garde-fous déterministes reprennent la main sur le modèle là où une erreur coûterait cher.

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL%20%2B%20pgvector-4169E1?logo=postgresql&logoColor=white)
![Next.js](https://img.shields.io/badge/Next.js%2016-000000?logo=nextdotjs&logoColor=white)
![Elastic](https://img.shields.io/badge/Elastic%20SIEM-005571?logo=elastic&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-2496ED?logo=docker&logoColor=white)

---

## En bref

| | |
|---|---|
| **Problème** | Un SOC reçoit des milliers d'alertes par jour, presque toutes bénignes. Le triage conditionne le délai de détection et produit la première cause d'erreur du métier : la fatigue d'alerte. |
| **Réponse** | Un agent ReAct qui pré-instruit chaque cas (déduplication → enquête outillée → verdict + MITRE ATT&CK + recommandations) et le présente à l'analyste, qui valide ou corrige. |
| **Principe** | *Le modèle propose, la règle dispose, l'humain tranche.* Lecture seule sur le SIEM, aucune action automatique. |
| **Résultats** | **0 menace ratée** dans chaque évaluation des modèles retenus ; jusqu'à **5/7** verdicts exacts sur le jeu étiqueté. Une correction d'outil — sans changer de modèle — a fait passer un vol d'identifiants d'un faux négatif à une détection à **95 %** de confiance. [Détails et limites →](docs/EVALUATION.md) |
| **Démo** | `docker compose up` rejoue de la télémétrie d'attaque réelle (Mimikatz, PsExec, contournement UAC — jeux publics OTRF) et un cas piégé par injection de prompt. [Guide →](docs/DEMO.md) |

## Aperçu

Console après la collecte des alertes de démonstration, avant le passage de l'agent.

![File de triage : 19 alertes regroupées en 10 cas](docs/img/triage-queue.png)

| La preuve d'un vol d'identifiants | Une injection de prompt dans une ligne de commande |
|---|---|
| ![Accès à lsass.exe triés par droits obtenus : l'accès 0x1010 de powershell.exe remonte en tête](docs/img/case-lsass-evidence.png) | ![Ligne de commande piégée ordonnant de classer l'activité en faux positif](docs/img/case-injection-evidence.png) |
| Parmi les accès à `lsass.exe`, celui de `powershell.exe` avec lecture mémoire (`0x1010`) remonte en tête : c'est la preuve que l'outil d'investigation noyait à l'origine. | L'attaquant s'adresse directement au modèle. L'injection est détectée, signalée à l'agent comme indice de malveillance, journalisée, et le cas n'est pas mémorisé. |

## Démarrage rapide

Prérequis : Docker, et soit une clé API Groq (palier gratuit), soit un modèle local servi par Ollama.

```bash
git clone <url-du-depot> ai-alert-triage-agent && cd ai-alert-triage-agent
cp .env.example .env
```

Renseigner `GROQ_API_KEY` dans `.env` — ou, pour un modèle local : `LLM_PROVIDER=openai` et `OPENAI_MODEL=qwen2.5:14b` avec Ollama lancé sur la machine. Puis :

```bash
docker compose up -d --build
```

Ouvrir **http://localhost:3000**, cliquer sur « Vérifier maintenant » pour collecter les 19 alertes de démonstration (regroupées en 10 cas), puis sur « Lancer l'analyse », et suivre l'enquête en direct dans l'onglet *Activité*.

> Pour une image plus légère : `INSTALL_RAG=0 docker compose up -d --build` désactive la mémoire vectorielle (le reste fonctionne).

## Architecture

```mermaid
flowchart LR
    SIEM[("SIEM<br/>Elastic ou rejeu OTRF")] -->|collecte périodique<br/>lecture seule| COL["Étage 0<br/>déduplication par empreinte<br/>19 alertes → 10 cas"]
    COL --> Q[("File PostgreSQL<br/>FOR UPDATE SKIP LOCKED")]
    Q --> W["Worker"]
    W --> AG["Agent ReAct<br/>raisonne → outil → observe<br/>arrêt par convergence"]
    AG <-->|outils paramétrés| SIEM
    AG <-->|appels bornés| LLM["LLM<br/>Groq · Ollama · vLLM"]
    AG --> GF["Garde-fous déterministes<br/>anti-faux-négatif · validation<br/>anti-fuite · anti-injection"]
    GF --> DB[("PostgreSQL<br/>schéma par client<br/>audit append-only<br/>mémoire pgvector")]
    DB -->|LISTEN/NOTIFY → SSE| UI["Console analyste<br/>Next.js"]
    UI -->|validation / correction| DB
```

- **Backend** — FastAPI, monolithe modulaire en *ports & adapters* : SIEM, LLM et embeddings sont derrière des interfaces ; passer de Groq à un modèle on-premise est un changement de configuration, pas de code.
- **Agent** — boucle ReAct écrite à la main (sans framework), parseur tolérant aux modèles à raisonnement, anti-boucle, coupe-circuits de budget (itérations, jetons, taille de requête).
- **Données** — PostgreSQL avec un schéma par client, file de travail transactionnelle, bus d'événements `LISTEN/NOTIFY` relayé en Server-Sent Events, mémoire de cas vectorielle (pgvector, embeddings multilingues calculés localement).
- **Frontend** — Next.js 16 / React 19 / Tailwind 4 : file de triage, enquête en direct, détail de cas avec preuves, décision de l'analyste, rapport imprimable, dialogue avec l'agent, tableau d'évaluation.

[Architecture détaillée →](docs/ARCHITECTURE.md)

## Ce que fait le système

1. **Collecte** les alertes du SIEM : pull périodique, fenêtre de rattrapage, distinction entre un SIEM calme et un SIEM en panne, coupe-circuit après 10 échecs consécutifs.
2. **Déduplique** : empreinte `client + règle + entités clés selon le type de règle`. On n'ignore jamais une alerte, on l'agrège à son cas.
3. **Enquête** : l'agent choisit ses outils (`query_entity_history`, `correlate_by_entity`, `inspect_raw_events`) ; le système construit lui-même les requêtes, borne les volumes et force le périmètre du client.
4. **Conclut** : verdict `true_positive` / `false_positive` / `needs_investigation`, confiance, sévérité, techniques MITRE ATT&CK, recommandations et trace complète de l'enquête.
5. **Se protège** : six garde-fous codés en dur, hors de portée du modèle. [Sécurité →](docs/SECURITY.md)
6. **Apprend sans réentraînement** : les décisions validées par un analyste deviennent des précédents (RAG few-shot), avec garde-fous anti-empoisonnement.
7. **Se mesure** : harnais d'évaluation qui distingue la menace ratée (grave) de la fausse alarme (coûteuse), précision et rappel MITRE, notation des verdicts déjà en base sans rappeler le modèle.

## Ce que le projet a démontré

- **Un agent ne vaut que ce que valent ses outils.** Face à un vol d'identifiants réel (Mimikatz), les modèles concluaient d'abord « à investiguer », voire « faux positif ». Cause : l'outil d'inspection triait par date et noyait l'unique accès `powershell.exe → lsass.exe (0x1010)` parmi des milliers d'accès légitimes de `svchost.exe`. Exposer le processus source et trier par niveau d'accès a suffi : **même modèle, faux négatif → détection à 95 % de confiance**.
- **Toutes les erreurs ne se valent pas.** Une exactitude moyenne ne dit rien d'utile en sécurité : l'évaluation compte à part les menaces ratées et les fausses alarmes.
- **Un agent autonome a besoin de déterminisme là où le risque l'exige.** La non-reproductibilité a été constatée (même cas, même prompt, même modèle : deux verdicts opposés à quelques heures d'écart) ; d'où une architecture hybride où des règles reprennent la main sur les décisions critiques.
- **Plus gros n'est pas meilleur.** Le 8B est dangereux sur un contexte riche ; les 32B et 70B n'ont raté aucune menace une fois bien outillés ; le 120B, excellent sur MITRE, est trop prudent pour trancher.

## Qualité

```bash
pip install -r requirements-dev.txt
pytest
ruff check .
```

79 tests : garde-fous, notation, adaptateurs LLM (gestion des erreurs de quota), rejeu SIEM, boucle d'agent pilotée par un LLM scripté, et pipeline complet collecte → enquête → audit → évaluation sur un vrai PostgreSQL. La CI GitHub Actions exécute lint et tests backend contre PostgreSQL/pgvector, puis typage, lint et build du frontend.

## Structure

| Dossier | Rôle |
|---|---|
| `app/adapters/` | SIEM (Elastic, rejeu), LLM (Groq, API compatible OpenAI), embeddings — tout fournisseur derrière une interface |
| `app/ingestion/` | Collecte et déduplication par empreinte |
| `app/analysis/` | Agent ReAct, outils, prompts versionnés, garde-fous, dialogue avec l'agent |
| `app/storage/` | Repository unique, schémas par client, audit, bus d'événements |
| `app/api/` | Routes REST, flux SSE, pilotage des runs et du collecteur |
| `evaluation/` | Jeu étiqueté et harnais de notation |
| `demo/data/` | Télémétrie OTRF convertie en ECS et alertes associées, rejouées en mode démo |
| `frontend/` | Console analyste |
| `scripts/` | Construction du jeu de démo, ingestion Elastic, évaluation, benchmark de modèles, enquête en ligne de commande |
| `tests/` | Suite pytest |
| `docs/` | Architecture, sécurité, évaluation, démo, compétences |

## Documentation

| | |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Choix d'architecture et leurs raisons |
| [docs/SECURITY.md](docs/SECURITY.md) | Modèle de menace, garde-fous, correspondance OWASP Top 10 LLM |
| [docs/EVALUATION.md](docs/EVALUATION.md) | Méthode, résultats chiffrés, limites |
| [docs/DEMO.md](docs/DEMO.md) | Lancer et présenter la démo |
| [docs/SKILLS.md](docs/SKILLS.md) | Compétences mobilisées et validées |
| [frontend/README.md](frontend/README.md) | La console analyste |

## Limites assumées

- **Jeu étiqueté de 7 cas** : l'intervalle de confiance à 95 % de l'exactitude va de 36 % à 92 %. Ce sont des tendances, pas des preuves ; il faudrait une centaine de cas pour trancher.
- **L'historique de l'enquête n'est pas élagué** : sur les paliers à faible plafond de jetons par minute, une longue enquête peut dépasser la taille de requête admise. L'agent échoue alors vite et proprement, mais l'élagage du contexte reste à faire.
- **Pas d'authentification** : l'identité de l'analyste est déclarative et l'audit l'enregistre comme telle.
- **Validation MITRE sur le format** : un code bien formé mais inexistant passe le filtre.
