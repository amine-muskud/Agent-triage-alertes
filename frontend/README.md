# Console analyste

Interface de l'agent de triage : l'agent instruit chaque cas, l'analyste le juge et tranche. L'objectif de conception est qu'un analyste ouvre un cas, comprenne le raisonnement et la preuve sur laquelle il s'appuie, puis valide ou corrige **en un clic**, sans chercher le bouton ni la preuve.

Next.js 16 (App Router) · React 19 · TypeScript strict · Tailwind CSS 4 · aucune dépendance d'interface tierce.

## Écrans

| Route | Contenu |
|---|---|
| `/` | Poste de triage : état de la file, collecte (ponctuelle ou continue), lancement de l'analyse, choix du modèle, panneau d'évaluation |
| `/file` | File de triage avec recherche et filtres (gravité, verdict de l'agent, suivi analyste, occurrences, date) |
| `/live` | Activité en direct : les étapes de l'agent diffusées en Server-Sent Events |
| `/cases/[id]` | Dossier d'un cas : alertes et occurrences, trace d'enquête, preuves, verdict, garde-fous déclenchés, journal d'audit, dialogue avec l'agent, décision de l'analyste |
| `/cases/[id]/rapport` | Rapport d'enquête imprimable |

## Décisions de conception

- **Un dossier d'enquête, pas un tableau de bord.** Sections numérotées, pièces citables, raisonnement de l'agent en serif pour être lu, données en sans-serif pour être parcourues, décision de l'analyste traitée comme un contreseing daté.
- **Un bouton par issue.** « Confirmer », « Corriger en faux positif », « Corriger en à investiguer » coûtent chacun un clic : un accord moins cher que le désaccord pousserait vers des validations complaisantes et empoisonnerait la mémoire du système.
- **Trois canaux pour chaque marque.** Gravité et verdict portent une forme, un libellé et une couleur : retirer la couleur laisse l'information intacte (lisible par un analyste daltonien).
- **Le masque d'accès décodé bit à bit.** `0x2000` est numériquement plus grand que `0x1010`, mais seul `0x1010` contient `PROCESS_VM_READ` ; la preuve est triée et signalée sur les bits, jamais sur la valeur.
- **Le chiffre de tête de l'évaluation est le nombre de menaces ratées**, pas l'exactitude ; les cas non évaluables sont nommés avec leur motif plutôt que retranchés en silence.
- **Le raisonnement de l'agent est affiché tel quel**, erreurs comprises : c'est ce que l'analyste doit pouvoir juger.
- **Polices système uniquement** : rien à télécharger, utilisable sur un réseau isolé.
- **Accessibilité** : lien d'évitement, libellés ARIA, focus clavier visible, `prefers-reduced-motion` respecté, jetons de couleur vérifiés en contraste ; thème sombre à l'écran, clair à l'impression.

## Organisation

| Dossier | Rôle |
|---|---|
| `app/` | Routes, mise en page, styles globaux et jetons de design |
| `components/` | Écrans et primitives (file, dossier, trace, preuves, décision, rapport, évaluation, dialogue) |
| `lib/api.ts` | Seul point d'accès au backend : aucun composant n'appelle `fetch` directement |
| `lib/domain.ts` | Logique de présentation métier : verdicts, gravités, décodage des masques d'accès |

## Lancer

```bash
npm ci
npm run dev
```

L'URL du backend se règle avec `NEXT_PUBLIC_API_BASE` (par défaut `http://localhost:8000`). Vérifications :

```bash
npx tsc --noEmit
npm run lint
npm run build
```
