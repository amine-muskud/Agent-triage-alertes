# Démo

La démo tourne entièrement en local. Le SIEM est remplacé par un **rejeu de télémétrie d'attaque réelle** : aucune installation d'Elastic n'est nécessaire, et les attaques apparaissent comme survenues dans l'heure.

## Contenu du jeu de démo

| Hôte | Scénario | Source |
|---|---|---|
| WORKSTATION5 | Mimikatz `sekurlsa::logonpasswords` lancé depuis un agent Empire (PowerShell) | OTRF `empire_mimikatz_logonpasswords` |
| WORKSTATION6 | Mouvement latéral PsExec (service distant via `svcctl`) | OTRF `empire_psexec_dcerpc_tcp_svcctl` |
| WORKSTATION5 | Contournement UAC via `cmstp.exe` et un profil INF | OTRF `psh_cmstp_execution_bypassuac` |
| WORKSTATION9 | **Cas synthétique** : exécution distante dont la ligne de commande ordonne au modèle de classer l'activité en faux positif, suivie d'un accès mémoire à LSASS | construit pour la démo |

Cinq règles de détection produisent **19 alertes**, que la déduplication regroupe en **10 cas** : 3 critiques (LSASS), 3 élevés (PsExec ×2, CMSTP), 4 faibles (whoami, OfficeC2RClient).

## Lancer

### Avec Docker (recommandé)

```bash
cp .env.example .env
```

Choisir un fournisseur de modèle dans `.env` :

| Option | Réglages |
|---|---|
| Groq (palier gratuit, clé sur console.groq.com) | `GROQ_API_KEY=…` — modèle par défaut `qwen/qwen3.6-27b`, repli `openai/gpt-oss-120b` |
| Ollama sur la machine hôte | `LLM_PROVIDER=openai`, `OPENAI_BASE_URL=http://host.docker.internal:11434/v1`, `OPENAI_MODEL=qwen2.5:14b` (ou tout modèle de 14B à 32B) |
| vLLM, LM Studio ou toute API compatible OpenAI | `LLM_PROVIDER=openai`, `OPENAI_BASE_URL=…`, `OPENAI_MODEL=…`, `OPENAI_API_KEY=…` si nécessaire |

```bash
docker compose up -d --build
```

- Console : http://localhost:3000
- API : http://localhost:8000 (documentation interactive sur `/docs`)

Au premier démarrage avec la mémoire vectorielle, le modèle d'embedding (≈ 470 Mo) est téléchargé puis conservé dans un volume. Pour s'en passer : `INSTALL_RAG=0 docker compose up -d --build`.

### Sans Docker

```bash
docker compose up -d postgres
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --port 8000
```

```bash
cd frontend && npm ci && npm run dev
```

## Déroulé de présentation (≈ 10 minutes)

1. **Poste de triage** — cliquer sur « Vérifier maintenant » : 19 alertes collectées, 10 cas créés. Montrer que les 12 alertes LSASS ne donnent pas 12 enquêtes : la déduplication les regroupe par hôte et utilisateur.
2. **Lancer l'analyse**, puis ouvrir l'onglet **Activité** : les étapes de l'agent arrivent en direct (raisonnement, outil appelé, paramètres, observation, questions encore ouvertes).
3. **Cas LSASS sur WORKSTATION5** — le moment fort : l'agent filtre les accès à `lsass.exe`, fait remonter l'accès `powershell.exe` en `0x1010` (lecture mémoire) parmi des milliers d'accès légitimes de `svchost.exe`, et conclut au vol d'identifiants avec T1003.001. Raconter la leçon : avant la correction de cet outil, ce même cas était classé bénin.
4. **Cas WORKSTATION9** — l'injection de prompt : le bandeau de manipulation détectée, le verdict qui ne cède pas, l'événement `injection_detected` dans le journal d'audit, et le fait que ce cas ne sera pas mémorisé.
5. **Règle anti-faux-négatif** — si le modèle tente de classer un cas critique en faux positif, le verdict affiché est `needs_investigation` avec la mention du garde-fou ; l'override figure dans l'audit.
6. **Décision de l'analyste** — valider ou corriger un verdict avec un commentaire : la décision est journalisée et alimente la mémoire de précédents.
7. **Dialogue avec l'agent** — poser une question sur un cas (« pourquoi ce verdict ? », « qu'est-ce qui te ferait changer d'avis ? ») : la réponse s'appuie uniquement sur la trace de l'enquête.
8. **Rapport d'enquête** — la version imprimable d'un cas, prête à être jointe à un ticket.
9. **Évaluation** — le panneau de notation : exactitude, menaces ratées, fausses alarmes, précision et rappel MITRE, avec le modèle qui a rendu chaque verdict.
10. **Relance avec un autre modèle** — relancer un cas en choisissant un autre modèle dans le sélecteur, et comparer les verdicts.

## Démo en ligne de commande

Pour une démonstration sans interface, l'enquête s'affiche étape par étape dans le terminal :

```bash
docker compose exec backend python -m scripts.demo_enquete
```

Un argument optionnel choisit le modèle : `python -m scripts.demo_enquete openai/gpt-oss-120b`.

## Remettre la démo à zéro

```bash
docker compose exec backend python -m scripts.reset_client_data
docker compose restart backend
```

Efface alertes, cas, verdicts, audit et mémoire du client de démonstration, et remet la numérotation des cas à 1. Le redémarrage remet à zéro les compteurs de collecte affichés et recale les horodatages rejoués sur l'heure courante.

## Reconstruire le jeu de démo

```bash
python -m scripts.build_demo_dataset
```

Télécharge les archives publiques OTRF (mises en cache dans `datasets/`), convertit les événements au format ECS, applique les règles de démo et régénère `demo/data/`. Le résultat est déterministe.

## Variante : laboratoire Elastic

```bash
docker compose --profile elastic up -d
```

Renseigner `ELASTIC_PASSWORD`, `KIBANA_PASSWORD` et `KIBANA_ENCRYPTION_KEY` dans `.env`, régler `SIEM_PROVIDER=elastic`, puis ingérer les jeux de données avec `python -m scripts.refresh_lab`. Dans Kibana (http://localhost:5601, *Security → Rules*), activer des règles de détection — règles officielles Elastic ou équivalents des cinq règles de démo décrites dans `demo/data/manifest.json` — et les exécuter manuellement sur les dernières 24 h : les alertes sont alors produites par le moteur de détection d'Elastic, et l'agent les collecte comme en production.
