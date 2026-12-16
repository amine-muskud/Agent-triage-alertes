# Compétences mobilisées

Ce projet couvre la chaîne complète d'un produit d'IA appliquée à la cybersécurité : conception d'agent, sécurité des LLM, connaissance du métier de la détection, évaluation rigoureuse, backend, interface et industrialisation. Chaque compétence ci-dessous renvoie à ce qui a été construit **et vérifié**.

## IA générative et agents LLM

| Compétence | Mise en œuvre |
|---|---|
| Conception d'agent | Boucle ReAct écrite sans framework : outils, arrêt par convergence sur les questions ouvertes, anti-entêtement, coupe-circuits d'itérations et de jetons (`app/analysis/agent.py`) |
| Ingénierie de prompt | Prompt système structuré (méthode d'enquête, asymétrie des erreurs, données hostiles, confidentialité), sortie JSON stricte, prompts versionnés et empreintés |
| Robustesse face aux modèles | Parseur tolérant (`<think>`, blocs Markdown), relance sur JSON invalide, validation de schéma en sortie |
| Multi-fournisseurs | Adaptateurs Groq et API compatible OpenAI (Ollama, vLLM) ; catalogue filtré par capacités ; repli automatique de modèle |
| RAG | Mémoire de cas pgvector, embeddings multilingues locaux, few-shot adaptatif sur précédents validés par un humain, consigne anti-copie |
| Choix de modèle par la mesure | Benchmark multi-runs, comparaison 8B / 32B / 70B / 120B sur profils d'erreur |
| Dialogue ancré | Questions-réponses sur une enquête close, limitées au dossier, sans pouvoir de modifier le verdict (`app/analysis/qa.py`) |

## Sécurité des systèmes à base de LLM

| Compétence | Mise en œuvre |
|---|---|
| Défense contre l'injection de prompt | Détection FR/EN, séparation instructions/données, neutralisation des délimiteurs dans les entrées et les observations d'outils, injection traitée comme indicateur de compromission |
| Garde-fous déterministes | Règle anti-faux-négatif hors de portée du modèle, validation et normalisation des sorties, filtre anti-fuite du prompt système |
| Anti-empoisonnement | Pas de mémorisation des cas piégés, précédents validés uniquement, seuil de similarité, top-k borné |
| Moindre privilège | Outils paramétrés, requêtes construites par le système, lecture seule, isolation par client |
| Référentiel | Correspondance complète avec l'OWASP Top 10 for LLM Applications 2025 ([SECURITY.md](SECURITY.md)) |

## Cybersécurité opérationnelle (détection et triage)

| Compétence | Mise en œuvre |
|---|---|
| Triage d'alertes SOC | Déduplication par empreinte, priorisation par sévérité, verdicts TP / FP / à investiguer, recommandations |
| Télémétrie Windows | Sysmon (création de processus, accès processus), décodage des masques `GrantedAccess` (`0x1010` = `PROCESS_VM_READ` : lecture mémoire de LSASS) |
| Techniques d'attaque | Vol d'identifiants (Mimikatz, T1003.001), mouvement latéral (PsExec, T1021.002 / T1569.002), contournement UAC (CMSTP, T1218.003 / T1548.002), reconnaissance (T1033) |
| MITRE ATT&CK | Mapping en sortie standard de chaque verdict, mesuré en précision et rappel |
| SIEM | Elastic / Kibana (moteur de détection, ECS), adaptateur de collecte, ingestion de jeux OTRF Security-Datasets |
| Ingénierie de détection | Écriture de règles pour la démo, choix de noms neutres pour ne pas biaiser le modèle |

## Évaluation et rigueur expérimentale

| Compétence | Mise en œuvre |
|---|---|
| Jeu étiqueté | 7 cas réels annotés avec vérité terrain, verdicts interdits, techniques attendues |
| Métriques adaptées au risque | Erreurs graves (menace ratée) distinguées des erreurs coûteuses (fausse alarme), sur-attribution MITRE sur cas bénins |
| Statistiques | Intervalle de confiance de Wilson, prise en compte du non-déterminisme, moyennes multi-runs |
| Évaluation à coût nul | Notation des verdicts persistés sans rappeler le modèle (≈ 350 000 jetons économisés par campagne) |
| Analyse des causes | Diagnostic d'un faux négatif grave jusqu'à l'outil d'investigation plutôt qu'au modèle |
| Honnêteté des résultats | Limites et étiquettes discutables documentées plutôt que masquées ([EVALUATION.md](EVALUATION.md)) |

## Backend et données

| Compétence | Mise en œuvre |
|---|---|
| Architecture | Monolithe modulaire, ports & adapters, injection des dépendances par fabrique et registre |
| API | FastAPI : 17 routes REST, flux Server-Sent Events, pilotage de runs et du collecteur |
| PostgreSQL | Schéma par client, file transactionnelle `FOR UPDATE SKIP LOCKED`, bus `LISTEN/NOTIFY`, pgvector, audit append-only |
| Concurrence | Threads de fond, verrous distincts pour éviter l'interblocage, course au démarrage corrigée (6 démarrages simultanés → 1 accepté) |
| Résilience | Classification des erreurs d'API (pic par minute, quota journalier, requête trop grosse), backoff, repli, coupe-circuit du collecteur, reprise des cas interrompus |

## Frontend

| Compétence | Mise en œuvre |
|---|---|
| Stack | Next.js 16 (App Router), React 19, TypeScript strict, Tailwind CSS 4 |
| Temps réel | Consommation SSE (`EventSource`, reconnexion native, état de connexion affiché), étapes de l'agent au fil de l'eau |
| UX métier | File de triage filtrable, preuves mises en avant, barre de décision analyste, rapport imprimable, panneau d'évaluation, choix du modèle |
| Accessibilité | Lien d'évitement, libellés ARIA, focus clavier visible |

## Industrialisation

| Compétence | Mise en œuvre |
|---|---|
| Conteneurs | Dockerfiles (frontend multi-étapes en sortie *standalone*), Docker Compose avec profil optionnel Elastic/Kibana |
| Tests | 79 tests pytest : doubles de test (LLM scripté, SIEM bouchon, transport HTTP simulé), test d'intégration sur PostgreSQL réel |
| CI | GitHub Actions : lint, format, tests contre un conteneur pgvector, typage, lint et build du frontend |
| Qualité | Ruff (lint + format), ESLint, TypeScript `--noEmit` |

---

## Formulations pour un CV

**Titre de projet**
> Agent IA de triage d'alertes de sécurité — Python, FastAPI, LLM, PostgreSQL/pgvector, Next.js

**Puces (français)**
- Conçu et développé un agent IA (ReAct, Python/FastAPI) qui enquête sur les alertes d'un SIEM Elastic à l'aide d'outils paramétrés et rend un verdict argumenté avec mapping MITRE ATT&CK, l'analyste gardant la décision finale.
- Mis en place une défense en profondeur alignée sur l'OWASP Top 10 LLM (détection d'injection de prompt, règle anti-faux-négatif déterministe, validation des sorties, anti-empoisonnement du RAG) : aucune menace ratée sur le jeu d'évaluation.
- Construit un harnais d'évaluation distinguant menaces ratées et fausses alarmes (précision/rappel MITRE, intervalle de Wilson) ; démontré qu'améliorer un outil d'investigation, sans changer de modèle, transforme un faux négatif grave en détection à 95 % de confiance.
- Architecturé un backend multi-fournisseurs (Groq, Ollama/vLLM) en ports & adapters sur PostgreSQL + pgvector : isolation par client, file `SKIP LOCKED`, temps réel `LISTEN/NOTIFY` → SSE, journal d'audit append-only.
- Réduit de 50,2 s à 0,9 s l'abandon des requêtes hors quota grâce à une classification des erreurs d'API et un repli automatique de modèle.
- Livré une console analyste Next.js/React/TypeScript, une démo Docker rejouant de la télémétrie d'attaque réelle et une CI GitHub Actions (79 tests).

**Bullets (English)**
- Designed and built an AI agent (ReAct, Python/FastAPI) that investigates SIEM alerts through parameterized tools and returns a reasoned verdict with MITRE ATT&CK mapping, keeping a human analyst in the loop.
- Implemented defense-in-depth aligned with the OWASP Top 10 for LLM Applications (prompt-injection detection, deterministic anti-false-negative rule, output validation, RAG poisoning safeguards): zero missed threats on the evaluation set.
- Built a risk-aware evaluation harness separating missed threats from false alarms (MITRE precision/recall, Wilson intervals); showed that fixing an investigation tool, not upgrading the model, turned a critical false negative into a 95 %-confidence detection.
- Architected a provider-agnostic backend (Groq, Ollama/vLLM) with ports & adapters on PostgreSQL + pgvector: per-tenant isolation, `SKIP LOCKED` work queue, `LISTEN/NOTIFY` → SSE streaming, append-only audit log.
- Cut quota-error failure time from 50.2 s to 0.9 s through API error classification and automatic model fallback.
- Shipped a Next.js/React/TypeScript analyst console, a Docker demo replaying real attack telemetry, and GitHub Actions CI (79 tests).

**Mots-clés**
Agents LLM · ReAct · RAG · pgvector · prompt injection · OWASP LLM Top 10 · SOC · SIEM · Elastic · Sysmon · MITRE ATT&CK · détection · Python · FastAPI · PostgreSQL · SSE · Next.js · React · TypeScript · Docker · GitHub Actions · pytest
