"use client";

import * as React from "react";

import type { Step } from "@/lib/api";
import { narrateTrace, toolLabel } from "@/lib/domain";

import { IconFlag, IconSearch } from "./icons";
import { EmptyState } from "./primitives";

export function InvestigationTrace({ steps }: { steps: Step[] | null | undefined }) {
  const trace = narrateTrace(steps);

  if (trace.length === 0) {
    return (
      <EmptyState
        title="Aucune étape enregistrée"
        message="L'agent n'a pas produit de trace exploitable pour ce cas. Le verdict, s'il existe, a été rendu sans enquête outillée traçable."
      />
    );
  }

  return (
    <ol className="space-y-0">
      {trace.map((step, index) => (
        <li key={`${step.n}-${index}`}>
          {step.gapBefore > 0 ? <Gap count={step.gapBefore} /> : null}
          <TraceStepView step={step} last={index === trace.length - 1} />
        </li>
      ))}
    </ol>
  );
}

function Gap({ count }: { count: number }) {
  return (
    <div className="flex gap-3">
      <div className="flex w-8 shrink-0 justify-center">
        <span className="h-full w-px border-l border-dashed border-line-strong" />
      </div>
      <p className="py-2 text-xs text-faint">
        {count > 1 ? `${count} tours illisibles` : "1 tour illisible"}
        {" — la sortie du modèle n'a pas pu être analysée. Les numéros conservent le trou."}
      </p>
    </div>
  );
}

function TraceStepView({
  step,
  last,
}: {
  step: ReturnType<typeof narrateTrace>[number];
  last: boolean;
}) {
  return (
    <div className="flex gap-3">
      <div className="flex w-8 shrink-0 flex-col items-center">
        <span
          className={[
            "mono flex h-8 w-8 items-center justify-center rounded-sm border text-sm font-semibold tnum",
            step.isConclusion
              ? "border-line-strong bg-raised text-ink"
              : "border-accent/50 bg-accent-tint text-accent",
          ].join(" ")}
        >
          {step.n}
        </span>
        {!last ? <span className="w-px flex-1 bg-line-strong" /> : null}
      </div>

      <div className={`min-w-0 flex-1 ${last ? "pb-1" : "pb-6"}`}>
        <p className="flex flex-wrap items-center gap-2 pt-1">
          <span className={step.isConclusion ? "text-ink" : "text-muted"}>
            {step.isConclusion ? <IconFlag size={14} /> : <IconSearch size={14} />}
          </span>
          <span className="font-medium text-ink">
            {step.isConclusion ? "Conclusion" : toolLabel(step.tool) || "Action"}
          </span>
          {!step.isConclusion && step.tool ? (
            <code className="mono rounded-sm bg-raised px-1.5 py-0.5 text-sm text-muted">
              {step.tool}
            </code>
          ) : null}
        </p>

        {step.motivatedBy.length > 0 ? (
          <p className="measure mt-2 text-sm text-muted">
            <span className="text-faint">Pourquoi cette étape — </span>
            questions laissées ouvertes à l&apos;étape {step.previousN} :{" "}
            {step.motivatedBy.join(" · ")}
          </p>
        ) : null}

        {step.thought ? (
          <p className="prose mt-2 text-ink">{step.thought}</p>
        ) : null}

        {step.params && Object.keys(step.params).length > 0 ? (
          <Params params={step.params} />
        ) : null}

        {step.observation ? <Observation text={step.observation} /> : null}

        {step.open_questions?.length ? (
          <div className="mt-3">
            <p className="text-xs text-muted">
              Questions encore ouvertes à ce tour
              {step.newQuestions.length > 0 && step.newQuestions.length < (step.open_questions?.length ?? 0)
                ? ` — dont ${step.newQuestions.length} apparue${step.newQuestions.length > 1 ? "s" : ""} ici`
                : ""}
            </p>
            <ul className="measure mt-1 space-y-1">
              {step.open_questions.map((question, index) => (
                <li key={index} className="flex gap-2 text-sm text-muted">
                  <span className="shrink-0 text-faint">—</span>
                  <span>{question}</span>
                </li>
              ))}
            </ul>
          </div>
        ) : null}
      </div>
    </div>
  );
}

function Params({ params }: { params: Record<string, unknown> }) {
  return (
    <dl className="mt-2 flex flex-wrap gap-x-4 gap-y-1 rounded-sm border border-line bg-surface px-2.5 py-1.5">
      {Object.entries(params).map(([key, value]) => (
        <span key={key} className="mono flex gap-1 text-sm">
          <dt className="text-faint">{key}</dt>
          <dd className="text-ink">{formatParam(value)}</dd>
        </span>
      ))}
    </dl>
  );
}

function formatParam(value: unknown): string {
  if (value === null || value === undefined) return "null";
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

const OBSERVATION_LINES = 6;

function Observation({ text }: { text: string }) {
  const lines = React.useMemo(() => text.replace(/\s+$/, "").split("\n"), [text]);
  const long = lines.length > OBSERVATION_LINES;
  const [open, setOpen] = React.useState(false);
  const shown = open || !long ? lines : lines.slice(0, OBSERVATION_LINES);

  return (
    <div className="mt-3">
      <p className="text-xs text-muted">Observation retournée par l&apos;outil</p>
      <pre className="mono mt-1 overflow-x-auto rounded-sm border border-line bg-surface px-2.5 py-2 text-sm text-ink">
        {shown.join("\n")}
      </pre>
      {long ? (
        <button
          type="button"
          onClick={() => setOpen((value) => !value)}
          className="mt-1 rounded-sm text-xs text-accent hover:underline"
        >
          {open
            ? "Replier l'observation"
            : `Afficher les ${lines.length - OBSERVATION_LINES} lignes restantes`}
        </button>
      ) : null}
    </div>
  );
}
