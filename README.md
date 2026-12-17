# Agent IA de triage d'alertes pour SOC

<p>
<img alt="Agent IA" src="https://img.shields.io/badge/Agent%20IA-6A4CE2?style=flat-square">
<img alt="LLM" src="https://img.shields.io/badge/LLM-257DE0?style=flat-square">
<img alt="ReAct" src="https://img.shields.io/badge/ReAct-00B894?style=flat-square">
<img alt="RAG" src="https://img.shields.io/badge/RAG-E24D8B?style=flat-square">
<img alt="Prompt injection" src="https://img.shields.io/badge/Prompt%20injection-EC4647?style=flat-square">
<img alt="Cybersécurité" src="https://img.shields.io/badge/Cybers%C3%A9curit%C3%A9-1F5FAD?style=flat-square">
<img alt="SOC" src="https://img.shields.io/badge/SOC-D28E05?style=flat-square">
<img alt="SIEM" src="https://img.shields.io/badge/SIEM-F47230?style=flat-square">
<img alt="MITRE ATT&amp;CK" src="https://img.shields.io/badge/MITRE%20ATT%26CK-C0392B?style=flat-square">
<img alt="Évaluation de LLM" src="https://img.shields.io/badge/%C3%89valuation%20de%20LLM-008A17?style=flat-square">
</p>
<p>
<img alt="Python" src="https://img.shields.io/badge/Python-3776AB?style=flat-square&amp;logo=python&amp;logoColor=white">
<img alt="FastAPI" src="https://img.shields.io/badge/FastAPI-009688?style=flat-square&amp;logo=fastapi&amp;logoColor=white">
<img alt="PostgreSQL" src="https://img.shields.io/badge/PostgreSQL-4169E1?style=flat-square&amp;logo=postgresql&amp;logoColor=white">
<img alt="pgvector" src="https://img.shields.io/badge/pgvector-336791?style=flat-square">
<img alt="Elasticsearch" src="https://img.shields.io/badge/Elasticsearch-005571?style=flat-square&amp;logo=elasticsearch&amp;logoColor=white">
<img alt="Kibana" src="https://img.shields.io/badge/Kibana-E8478B?style=flat-square&amp;logo=kibana&amp;logoColor=white">
<img alt="Groq" src="https://img.shields.io/badge/Groq-F55036?style=flat-square">
<img alt="Ollama" src="https://img.shields.io/badge/Ollama-000000?style=flat-square&amp;logo=ollama&amp;logoColor=white">
<img alt="Hugging Face" src="https://img.shields.io/badge/Hugging%20Face-FFB000?style=flat-square&amp;logo=huggingface&amp;logoColor=white">
<img alt="Next.js" src="https://img.shields.io/badge/Next.js-000000?style=flat-square&amp;logo=nextdotjs&amp;logoColor=white">
<img alt="React" src="https://img.shields.io/badge/React-087EA4?style=flat-square&amp;logo=react&amp;logoColor=white">
<img alt="TypeScript" src="https://img.shields.io/badge/TypeScript-3178C6?style=flat-square&amp;logo=typescript&amp;logoColor=white">
<img alt="Tailwind CSS" src="https://img.shields.io/badge/Tailwind%20CSS-06B6D4?style=flat-square&amp;logo=tailwindcss&amp;logoColor=white">
<img alt="Docker" src="https://img.shields.io/badge/Docker-2496ED?style=flat-square&amp;logo=docker&amp;logoColor=white">
<img alt="pytest" src="https://img.shields.io/badge/pytest-0A9EDC?style=flat-square&amp;logo=pytest&amp;logoColor=white">
<img alt="GitHub Actions" src="https://img.shields.io/badge/GitHub%20Actions-2088FF?style=flat-square&amp;logo=githubactions&amp;logoColor=white">
</p>

Agent LLM qui automatise le triage de niveau 1 dans un SOC. Il récupère les alertes du SIEM, les regroupe en cas, mène pour chaque cas une enquête ReAct dans les logs avec des outils paramétrés, puis produit un verdict structuré : classification, confiance, gravité, techniques MITRE ATT&CK et recommandations. Ce verdict passe par des garde-fous déterministes avant d'être présenté à l'analyste, qui valide ou corrige. Toutes les étapes sont tracées dans un journal d'audit en ajout seul.

Le projet comprend le backend Python (FastAPI, worker, PostgreSQL avec pgvector), l'agent écrit sans framework, la mémoire RAG des cas validés, un banc d'évaluation, l'interface analyste en Next.js avec suivi des enquêtes en temps réel, et un mode démo qui rejoue des logs d'attaque publics sans SIEM.

![File de triage après collecte : 19 alertes regroupées en 10 cas](docs/img/triage-queue.png)

## Architecture

Monolithe modulaire. Le SIEM, le fournisseur LLM et le modèle d'embeddings sont derrière des interfaces d'adaptateur, ce qui permet de passer d'Elastic au mode démo ou de Groq à un modèle local sans toucher à l'agent.

1. Collecte : un collecteur interroge le SIEM toutes les 60 secondes (200 alertes maximum par passage) avec un compte en lecture seule.
2. Déduplication : chaque alerte reçoit une empreinte `sha256(client | règle | entités)` (hôte, utilisateur, processus selon la règle). Les alertes de même empreinte forment un cas : 19 alertes donnent 10 cas dans la démo.
3. File de travail : les cas sont stockés dans PostgreSQL avec un schéma par client. Les workers consomment la file avec `SELECT … FOR UPDATE SKIP LOCKED`, sans broker externe. Un cas resté bloqué après un arrêt du serveur est remis en file au démarrage.
4. Enquête : boucle ReAct (section suivante).
5. Contrôle : le verdict passe par la couche de sécurité (`app/analysis/security.py`) puis est enregistré avec le modèle utilisé et l'empreinte du prompt.
6. Restitution : chaque étape est publiée avec `pg_notify`, relayée par l'API en Server-Sent Events et affichée en direct dans l'interface.
7. Décision : l'analyste confirme ou corrige. Les décisions alimentent le journal d'audit et la mémoire RAG.

![Accès à lsass.exe triés par droits obtenus : l'accès de powershell.exe en lecture mémoire remonte en tête](docs/img/case-lsass-evidence.png)

## Agent ReAct

Boucle écrite à la main (`app/analysis/agent.py`). À chaque tour, le modèle répond en JSON : soit un appel d'outil avec ses paramètres, soit un verdict final. L'observation est ajoutée à l'historique et la boucle repart.

| Paramètre | Valeur |
|---|---|
| Tours maximum | 20 |
| Budget par enquête | 60 000 tokens |
| Tokens par tour | 2 048, température 0,2 |
| Compaction de l'historique | au delà de 24 000 caractères : suppression des anciens blocs `<think>`, observations anciennes coupées à 600 caractères, 2 derniers tours conservés en entier |
| Boucles | avertissement injecté si le modèle répète exactement le même appel d'outil |
| Parsing | extraction tolérante du JSON, compatible avec les modèles qui raisonnent dans des balises `<think>` |

Le verdict final contient la classification (`true_positive`, `false_positive` ou `needs_investigation`), la confiance entre 0 et 1, la gravité, les techniques ATT&CK, la justification et les actions recommandées.

## Outils d'investigation

Les outils sont paramétrés : le modèle fournit seulement un type d'entité (`host` ou `user`), une valeur et une fenêtre en heures, et c'est le code qui construit la requête SIEM en y ajoutant le filtre du client. Le modèle ne peut pas écrire de requête libre ni sortir de son périmètre.

| Outil | Rôle |
|---|---|
| `query_entity_history` | historique d'un hôte ou d'un utilisateur sur une fenêtre de temps |
| `correlate_by_entity` | comptes vus sur une machine, ou machines où un compte est apparu |
| `inspect_raw_events` | événements bruts détaillés (25 au maximum), triés par niveau de suspicion |

`inspect_raw_events` affiche le processus source, décode les masques d'accès (par exemple `0x1010` en `PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION`) et classe les événements du plus suspect au moins suspect. Sur le jeu Mimikatz, la version qui triait par date noyait le seul accès malveillant à `lsass.exe` parmi des milliers d'accès de `svchost.exe` : l'agent concluait à un faux positif. Avec le tri par suspicion et le même modèle, le cas est détecté avec 95 % de confiance.

## Garde-fous

Une partie des logs est contrôlée par l'attaquant (lignes de commande, noms de fichiers, noms de machines). Les protections sont appliquées dans le code, hors du modèle, et reliées au Top 10 OWASP pour les applications LLM dans [docs/SECURITY.md](docs/SECURITY.md).

| Protection | Implémentation |
|---|---|
| Détection d'injection | 14 motifs (français et anglais) recherchés dans les champs contrôlables par l'attaquant ; une détection est signalée à l'agent, tracée dans l'audit, et rend le cas plus suspect |
| Nettoyage des entrées | neutralisation des fausses balises (`<system>`…) et troncature des champs longs, sans perte de la preuve |
| Anti faux négatif | un cas critique ne peut pas être classé `false_positive` par le modèle seul ; un cas grave en `false_positive` sous 70 % de confiance passe en `needs_investigation` |
| Validation de sortie | verdict inconnu, confiance hors de [0, 1] ou code MITRE absent de la liste officielle ATT&CK (706 techniques) corrigés et tracés |
| Fuite de prompt | champ masqué si la réponse reprend des fragments du prompt système |
| Mémoire | un cas avec injection détectée n'est jamais indexé dans la mémoire RAG |
| Audit | journal en ajout seul, avec modèle et empreinte du prompt pour chaque verdict |

La règle anti faux négatif répond à une instabilité mesurée : le même cas, avec le même prompt et le même modèle, a reçu deux verdicts opposés à quelques heures d'écart.

![Ligne de commande contenant une injection de prompt dans le cas de démonstration](docs/img/case-injection-evidence.png)

## Mémoire RAG

Les cas validés ou corrigés par un analyste sont encodés avec sentence-transformers (MiniLM multilingue, CPU) et stockés dans PostgreSQL avec pgvector. Avant chaque enquête, les 3 cas les plus proches (distance cosinus, similarité minimale 0,5) sont injectés dans le prompt comme exemples. Seuls les cas validés par un humain sont indexés, et le prompt demande explicitement de ne pas recopier le verdict des exemples. Lors d'un test avec deux exemples classés `true_positive`, l'agent a conservé un verdict prudent conforme à sa propre enquête.

## Fournisseurs LLM

| Élément | Détail |
|---|---|
| Fournisseurs | Groq, ou tout serveur compatible OpenAI (Ollama, vLLM) |
| Erreur 429, limite par minute | attente puis nouvel essai |
| Erreur 429, quota journalier | bascule immédiate sur un modèle de secours |
| Requête trop grande | arrêt immédiat avec message explicite (abandon en 0,9 s au lieu de 50,2 s) |
| Catalogue de modèles | 6 modèles Groq utilisables sur 13, limite de 8 000 à 70 000 tokens par minute affichée dans l'interface |

Comparaison sur le banc d'évaluation : le modèle 8B rate des attaques quand le contexte grandit ; les modèles 32B et 70B n'en ratent aucune une fois les outils corrigés ; le 120B identifie bien les techniques MITRE mais conclut trop souvent `needs_investigation`.

## Interface analyste

Next.js 16, React 19, TypeScript et Tailwind CSS 4. Chaque cas est présenté comme un dossier : alertes d'origine, verdict, étapes de l'enquête en direct (SSE), événements bruts servant de preuve, journal d'audit. Un bouton par décision (« Confirmer Menace », « Corriger en Faux positif »…) pour que valider ne soit pas plus rapide que corriger. Gravité et verdict codés par forme et libellé en plus de la couleur. Questions à l'agent sur son enquête, impression d'un rapport, choix du modèle et résultats d'évaluation. Le lancement d'analyse est protégé contre les démarrages concurrents (1 accepté sur 6 lancements simultanés).

## Données

Développement sur Elastic et Kibana 8.17 en Docker, avec le moteur de détection d'Elastic, alimentés par les [Security-Datasets](https://github.com/OTRF/Security-Datasets) de l'OTRF : de vraies attaques jouées dans un laboratoire Windows (domaine `theshire.local`), avec la télémétrie Sysmon et Windows complète.

| Jeu de données | Scénario | Événements |
|---|---|---|
| `empire_mimikatz_logonpasswords` | vol d'identifiants en mémoire LSASS (T1003.001) sur WORKSTATION5 | 6 026 |
| `empire_psexec_dcerpc_tcp_svcctl` | mouvement latéral PsExec vers WORKSTATION6 | 4 348 |
| `psh_cmstp_execution_bypassuac` | contournement de l'UAC avec `cmstp.exe` | 1 166 |
| cas construit | ligne de commande contenant une injection de prompt (WORKSTATION9) | 3 |

Le mode démo utilise un adaptateur SIEM de rejeu : logs convertis au format ECS, 5 règles de détection (19 alertes), horodatages décalés pour placer les attaques dans la dernière heure.

## Évaluation

Banc de 7 cas étiquetés : 4 attaques (PsExec, deux accès LSASS, CMSTP) et 3 activités légitimes (`whoami` deux fois, mise à jour Office). Les faux négatifs et les faux positifs sont comptés séparément, et les techniques MITRE sont évaluées en rappel et en précision. Le banc peut rejouer l'agent ou noter les verdicts déjà enregistrés.

| Mesure | Résultat |
|---|---|
| Attaques classées légitimes | 0 sur toutes les campagnes des modèles retenus |
| Exactitude | 4/6 (67 %) puis 5/7 (71 %), 57 % sur une relance de la même campagne |
| Fausses alertes | 1 sur la deuxième campagne |
| Rappel MITRE | 63 % |
| Précision MITRE | 54 % |
| Coût d'une campagne | environ 350 000 tokens en rejouant l'agent, 0 en notant les verdicts enregistrés |

Avec 7 cas, l'intervalle de confiance à 95 % sur 5/7 va de 36 % à 92 % : ces chiffres donnent des tendances, pas un taux précis. Détails dans [docs/EVALUATION.md](docs/EVALUATION.md).

## Stack

| Partie | Technologies |
|---|---|
| Backend | Python 3.12, FastAPI, psycopg 3 |
| Agent | boucle ReAct maison, sans LangChain |
| Modèles | Groq, Ollama, vLLM |
| Base de données | PostgreSQL 16, pgvector |
| Embeddings | sentence-transformers (MiniLM multilingue) |
| SIEM | Elastic et Kibana 8.17, adaptateur de rejeu |
| Interface | Next.js 16, React 19, TypeScript, Tailwind CSS 4 |
| Temps réel | PostgreSQL LISTEN/NOTIFY, Server-Sent Events |
| Déploiement | Docker, Docker Compose |
| Qualité | pytest (82 tests dont un pipeline complet sur PostgreSQL), ruff, ESLint, GitHub Actions |

## Lancer la démo

Prérequis : Docker, et une clé API Groq (offre gratuite sur console.groq.com) ou un modèle local avec Ollama.

```bash
git clone https://github.com/amine-muskud/Agent-triage-alertes.git
cd Agent-triage-alertes
cp .env.example .env
```

Renseigner `GROQ_API_KEY` dans `.env`. Pour Ollama : `LLM_PROVIDER=openai` et `OPENAI_MODEL=qwen2.5:14b` (ou un modèle de 14 à 32 milliards de paramètres).

```bash
docker compose up -d --build
```

Interface sur http://localhost:3000 : « Vérifier maintenant » pour collecter les alertes, puis « Lancer l'analyse ». L'onglet « Activité » affiche l'enquête en direct. API sur http://localhost:8000, documentation OpenAPI sur http://localhost:8000/docs.

`INSTALL_RAG=0 docker compose up -d --build` construit une image sans PyTorch, sans la mémoire RAG.

Tests :

```bash
pip install -r requirements-dev.txt
pytest
```

Déroulé de démonstration complet dans [docs/DEMO.md](docs/DEMO.md).

## Organisation du code

| Dossier | Contenu |
|---|---|
| `app/adapters/` | adaptateurs SIEM (Elastic, rejeu), LLM (Groq, compatible OpenAI), embeddings |
| `app/ingestion/` | collecte et déduplication par empreinte |
| `app/analysis/` | agent, outils, prompts, garde-fous, liste ATT&CK |
| `app/storage/` | accès PostgreSQL, schéma par client, audit, notifications |
| `app/api/` | routes FastAPI, SSE, lancement des analyses |
| `app/worker/` | consommation de la file et exécution des enquêtes |
| `evaluation/` | jeu étiqueté et calcul des métriques |
| `demo/data/` | logs ECS et alertes rejoués par le mode démo |
| `frontend/` | interface analyste |
| `scripts/` | génération des données de démo et de la liste ATT&CK, import Elastic, évaluation, comparaison de modèles, enquête en ligne de commande |
| `tests/` | tests pytest |
| `docs/` | documentation détaillée |

## Documentation

| Document | Contenu |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | architecture détaillée |
| [docs/SECURITY.md](docs/SECURITY.md) | modèle de menace, protections, correspondance OWASP |
| [docs/EVALUATION.md](docs/EVALUATION.md) | méthode d'évaluation et résultats complets |
| [docs/DEMO.md](docs/DEMO.md) | lancement et présentation de la démo |
| [docs/SKILLS.md](docs/SKILLS.md) | compétences mises en œuvre |
| [frontend/README.md](frontend/README.md) | interface |
