"use client";

import * as React from "react";

import { ApiError, getEvaluation, type EvalCase, type Evaluation } from "@/lib/api";
import { verdict as verdictMeta } from "@/lib/domain";

import { Figure } from "./figures";
import { IconCheck, IconWarning } from "./icons";
import { Callout, Section, Skeleton } from "./primitives";

export function EvaluationPanel() {
  const [donnees, setDonnees] = React.useState<Evaluation | null>(null);
  const [erreur, setErreur] = React.useState<ApiError | null>(null);

  React.useEffect(() => {
    const controleur = new AbortController();
    (async () => {
      try {
        const e = await getEvaluation(controleur.signal);
        if (!controleur.signal.aborted) setDonnees(e);
      } catch (cause) {
        if (controleur.signal.aborted) return;
        setErreur(cause instanceof ApiError ? cause : new ApiError(0, null, String(cause)));
      }
    })();
    return () => controleur.abort();
  }, []);

  if (erreur) {
    return (
      <Section id="evaluation" title="Évaluation sur le jeu étiqueté">
        <Callout tone="high" title="Le harnais d'évaluation n'a pas répondu">
          <p className="measure">
            {erreur.message} Les chiffres ci-dessous seraient invérifiables : rien n&apos;est
            affiché plutôt qu&apos;une valeur dont on ne sait pas d&apos;où elle vient.
          </p>
        </Callout>
      </Section>
    );
  }

  if (!donnees) {
    return (
      <Section id="evaluation" title="Évaluation sur le jeu étiqueté">
        <Skeleton className="h-24 w-full max-w-2xl" />
      </Section>
    );
  }

  const total = donnees.evaluated + donnees.skipped.length;

  return (
    <Section
      id="evaluation"
      title="Évaluation sur le jeu étiqueté"
      aside={`${donnees.evaluated} cas sur ${total}`}
    >
      <div className="space-y-5">
        <p className="measure text-sm text-muted">
          Les verdicts déjà enregistrés sont comparés à un jeu de cas étiquetés à la main.
          C&apos;est une mesure de <span className="text-ink">ce qui est en base</span>, produit
          par les modèles et les prompts de leur époque — pas de l&apos;agent tel qu&apos;il est
          aujourd&apos;hui. Chaque cas ci-dessous porte le verdict qui a réellement été rendu.
        </p>

        <dl className="flex flex-wrap gap-x-10 gap-y-4">
          <Figure
            label="Menaces ratées"
            value={donnees.grave_errors}
            tone={donnees.grave_errors > 0 ? "critical" : "ok"}
            note={
              donnees.grave_errors > 0
                ? "classées bénignes — inacceptable"
                : "aucune menace classée bénigne"
            }
            icon={
              donnees.grave_errors > 0 ? <IconWarning size={13} /> : <IconCheck size={13} />
            }
          />
          <Figure
            label="Fausses alarmes"
            value={donnees.costly_errors}
            tone={donnees.costly_errors > 0 ? "accent" : "ok"}
            note="bénin classé menace — coûteux, mais rien ne passe"
          />
          <Figure
            label="Verdicts justes"
            value={
              donnees.accuracy === null
                ? "—"
                : `${donnees.correct}/${donnees.evaluated}`
            }
            note={
              donnees.accuracy === null
                ? "aucun cas évaluable"
                : `${Math.round(donnees.accuracy * 100)} % d'exactitude`
            }
          />
          {donnees.mitre ? (
            <>
              <Figure
                label="MITRE — rappel"
                value={`${Math.round(donnees.mitre.recall * 100)} %`}
                note={`des techniques attendues, retrouvées — sur ${donnees.mitre.evaluable} cas`}
              />
              <Figure
                label="MITRE — précision"
                value={`${Math.round(donnees.mitre.precision * 100)} %`}
                note={`des techniques annoncées, justes — sur ${donnees.mitre.evaluable} cas`}
              />
              {donnees.mitre.benign_cases > 0 ? (
                <Figure
                  label="Techniques sur cas bénins"
                  value={donnees.mitre.techniques_on_benign}
                  tone={donnees.mitre.benign_with_techniques > 0 ? "accent" : "ok"}
                  note={
                    donnees.mitre.benign_with_techniques > 0
                      ? `attribuées à tort sur ${donnees.mitre.benign_with_techniques} des ${donnees.mitre.benign_cases} cas bénins — hors du calcul ci-dessus`
                      : `aucune sur les ${donnees.mitre.benign_cases} cas bénins`
                  }
                />
              ) : null}
            </>
          ) : null}
        </dl>

        {donnees.skipped.length > 0 ? (
          <Callout tone="neutral" title={`${donnees.skipped.length} cas non évalué${donnees.skipped.length > 1 ? "s" : ""}`}>
            <ul className="measure space-y-1">
              {donnees.skipped.map((s) => (
                <li key={s.gold_id} className="text-sm">
                  <span className="mono text-faint">{s.gold_id}</span>{" "}
                  <span className="text-ink">{s.title}</span> — {s.raison}
                  {s.case_id ? <span className="text-faint tnum"> (cas n° {s.case_id})</span> : null}
                </li>
              ))}
            </ul>
          </Callout>
        ) : null}

        <TableauCas cas={donnees.cases} />
      </div>
    </Section>
  );
}


function TableauCas({ cas }: { cas: EvalCase[] }) {
  if (cas.length === 0) return null;

  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[720px] border-collapse text-left">
        <caption className="sr-only">
          Détail par cas du jeu étiqueté : verdict attendu, verdict rendu, techniques MITRE.
        </caption>
        <thead>
          <tr className="border-b border-line text-xs text-muted">
            <th scope="col" className="py-2 pr-3 font-medium">Cas</th>
            <th scope="col" className="px-3 py-2 font-medium">Attendu</th>
            <th scope="col" className="px-3 py-2 font-medium">Rendu par l&apos;agent</th>
            <th scope="col" className="px-3 py-2 font-medium">MITRE</th>
          </tr>
        </thead>
        <tbody>
          {cas.map((c) => (
            <tr key={c.gold_id} className="border-b border-line align-top">
              <td className="py-2 pr-3">
                <span className="mono text-xs text-faint">{c.gold_id}</span>
                <span className="mt-0.5 block text-sm text-ink">{c.title}</span>
              </td>
              <td className="px-3 py-2 text-sm text-muted">
                {verdictMeta(c.expected).label}
              </td>
              <td className="px-3 py-2 text-sm">
                <Rendu cas={c} />
              </td>
              <td className="px-3 py-2 text-sm">
                <Mitre cas={c} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Rendu({ cas }: { cas: EvalCase }) {
  const meta = verdictMeta(cas.got);

  if (cas.correct) {
    return (
      <span className="inline-flex items-center gap-1.5">
        <span className="text-ok">
          <IconCheck size={14} />
        </span>
        <span className="text-ink">{meta.label}</span>
      </span>
    );
  }

  return (
    <span className="block">
      <span className="inline-flex items-center gap-1.5">
        {cas.grave_error || cas.costly_error ? (
          <span className={cas.grave_error ? "text-critical" : "text-high"}>
            <IconWarning size={14} />
          </span>
        ) : null}
        <span style={{ color: meta.color }}>{meta.label}</span>
      </span>
      <span className="mt-0.5 block text-xs text-faint">
        {cas.grave_error
          ? "menace classée bénigne — l'attaque passe"
          : cas.costly_error
            ? "bénin classé menace — temps d'analyste perdu"
            : "écart sans danger : escaladé au lieu d'être tranché, un humain regarde"}
      </span>
    </span>
  );
}

function Mitre({ cas }: { cas: EvalCase }) {
  const trouvees = cas.expected_mitre.filter((t) => cas.got_mitre.includes(t));
  const manquees = cas.expected_mitre.filter((t) => !cas.got_mitre.includes(t));
  const enTrop = cas.got_mitre.filter((t) => !cas.expected_mitre.includes(t));

  if (cas.expected_mitre.length === 0) {
    return (
      <span className="block text-xs">
        <span className="text-faint">Aucune attendue</span>
        {enTrop.length > 0 ? (
          <span className="mt-0.5 block">
            <span className="text-high">Annoncées quand même</span>{" "}
            <span className="mono text-muted">{enTrop.join(", ")}</span>
          </span>
        ) : null}
      </span>
    );
  }

  return (
    <span className="block text-xs">
      {trouvees.length > 0 ? (
        <span className="block">
          <span className="text-ok">Trouvées</span>{" "}
          <span className="mono text-ink">{trouvees.join(", ")}</span>
        </span>
      ) : null}
      {manquees.length > 0 ? (
        <span className="mt-0.5 block">
          <span className="text-high">Manquées</span>{" "}
          <span className="mono text-muted">{manquees.join(", ")}</span>
        </span>
      ) : null}
      {enTrop.length > 0 ? (
        <span className="mt-0.5 block">
          <span className="text-faint">En trop</span>{" "}
          <span className="mono text-faint">{enTrop.join(", ")}</span>
        </span>
      ) : null}
      <span className="mt-1 block text-faint tnum">
        rappel {Math.round(cas.mitre_recall * 100)} % · précision{" "}
        {Math.round(cas.mitre_precision * 100)} %
      </span>
    </span>
  );
}
