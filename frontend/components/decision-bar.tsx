"use client";

import * as React from "react";

import { ApiError, sendFeedback } from "@/lib/api";
import { useAnalyste } from "@/lib/analyst";
import {
  VERDICT_CHOICES,
  formatDateTimePrecise,
  verdict as verdictMeta,
  type HumanDecision,
} from "@/lib/domain";

import { IconCheck, IconPencil } from "./icons";
import { VerdictMark } from "./marks";
import { Button, Callout } from "./primitives";

export function DecisionBar({
  caseId,
  aiVerdict,
  existing,
  onRecorded,
}: {
  caseId: number;
  aiVerdict: string | null;
  existing: HumanDecision | null;
  onRecorded: () => void;
}) {
  const [comment, setComment] = React.useState("");
  const [showComment, setShowComment] = React.useState(false);
  const [analyste, setAnalyste] = useAnalyste();
  const [pending, setPending] = React.useState<string | null>(null);
  const [error, setError] = React.useState<ApiError | null>(null);
  const [editing, setEditing] = React.useState(false);

  const [justRecorded, setJustRecorded] = React.useState<HumanDecision | null>(null);
  const recorded = justRecorded ?? existing;

  async function decide(chosen: string) {
    setPending(chosen);
    setError(null);
    try {
      await sendFeedback(caseId, {
        validated: true,
        human_verdict: chosen,
        comment: comment.trim() || null,
        analyst: analyste.trim() || null,
      });
      setJustRecorded({
        id: -1,
        validated: true,
        humanVerdict: chosen,
        comment: comment.trim() || undefined,
        createdAt: new Date().toISOString(),
        analyst: analyste.trim() || undefined,
      });
      setEditing(false);
      setShowComment(false);
      setComment("");
      onRecorded();
    } catch (cause) {
      setError(cause instanceof ApiError ? cause : new ApiError(0, null, String(cause)));
    } finally {
      setPending(null);
    }
  }

  const settled = recorded && !editing;

  return (
    <section
      aria-label="Décision analyste"
      className="sticky bottom-0 mt-10 border-t border-line bg-surface"
      style={{ zIndex: "var(--z-bar)", boxShadow: "var(--shadow-bar)" }}
    >
      <div className="mx-auto max-w-[1400px] px-4 py-3">
        {settled ? (
          <RecordedDecision decision={recorded} onEdit={() => setEditing(true)} />
        ) : (
          <>
            {error ? (
              <div className="mb-3">
                <FeedbackError error={error} />
              </div>
            ) : null}

            {showComment ? (
              <div className="mb-3 grid gap-3 sm:grid-cols-[minmax(0,1fr)_220px]">
                <div>
                <label htmlFor="commentaire" className="text-xs text-muted">
                  Commentaire (optionnel, joint à la décision quelle qu&apos;elle soit)
                </label>
                <textarea
                  id="commentaire"
                  value={comment}
                  onChange={(event) => setComment(event.target.value)}
                  rows={2}
                  autoFocus
                  placeholder="Ce que l'agent a manqué, le contexte qu'il ne pouvait pas connaître…"
                  className="mt-1 block w-full rounded-md border border-line-strong bg-raised px-2.5 py-2 text-base text-ink placeholder:text-faint"
                />
                </div>

                <div>
                  <label htmlFor="analyste" className="text-xs text-muted">
                    Qui tranche
                  </label>
                  <input
                    id="analyste"
                    value={analyste}
                    onChange={(event) => setAnalyste(event.target.value)}
                    placeholder="votre nom"
                    className="mt-1 block w-full rounded-md border border-line-strong bg-raised px-2.5 py-2 text-base text-ink placeholder:text-faint"
                  />
                  <p className="mt-1 text-xs text-faint">
                    Déclaratif, non authentifié — inscrit tel quel au journal.
                  </p>
                </div>
              </div>
            ) : null}

            <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-3">
              <div className="min-w-0">
                <p className="font-semibold text-ink">
                  {aiVerdict ? "Votre décision" : "Rien à trancher pour l'instant"}
                </p>
                <p className="text-sm text-muted">
                  {aiVerdict
                    ? "L'agent a proposé, vous disposez. Un clic, quelle que soit l'issue."
                    : "L'agent n'a pas encore analysé ce cas : il n'y a pas de verdict à valider ou à corriger."}
                </p>
              </div>

              {aiVerdict ? (
                <div className="flex w-full flex-col items-stretch gap-2 sm:w-auto sm:flex-row sm:items-center">
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                  {orderedChoices(aiVerdict).map((choice) => {
                    const agrees = choice.key === verdictMeta(aiVerdict).key;
                    return (
                      <Button
                        key={choice.key}
                        size="lg"
                        variant="outline"
                        loading={pending === choice.key}
                        disabled={pending !== null && pending !== choice.key}
                        onClick={() => decide(choice.key)}
                        className="w-full justify-start sm:min-w-[224px]"
                        icon={
                          pending === choice.key ? undefined : agrees ? (
                            <IconCheck size={15} />
                          ) : (
                            <IconPencil size={15} />
                          )
                        }
                      >
                        <span className="flex items-baseline gap-1.5 text-left">
                          <span className="text-muted">{agrees ? "Confirmer" : "Corriger en"}</span>
                          <span className="font-medium">{choice.short}</span>
                        </span>
                      </Button>
                    );
                  })}
                  </div>

                  <div className="flex items-center gap-1">
                    <Button
                      size="sm"
                      variant="quiet"
                      onClick={() => setShowComment((value) => !value)}
                      aria-expanded={showComment}
                    >
                      {showComment ? "Masquer le commentaire" : "Commenter"}
                    </Button>

                    {editing ? (
                      <Button size="sm" variant="quiet" onClick={() => setEditing(false)}>
                        Annuler
                      </Button>
                    ) : null}
                  </div>
                </div>
              ) : null}
            </div>
          </>
        )}
      </div>
    </section>
  );
}

function orderedChoices(aiVerdict: string) {
  const key = verdictMeta(aiVerdict).key;
  const agreeing = VERDICT_CHOICES.filter((choice) => choice.key === key);
  const others = VERDICT_CHOICES.filter((choice) => choice.key !== key);
  return agreeing.length > 0 ? [...agreeing, ...others] : others;
}


function RecordedDecision({
  decision,
  onEdit,
}: {
  decision: HumanDecision;
  onEdit: () => void;
}) {
  const meta = decision.humanVerdict ? verdictMeta(decision.humanVerdict) : null;

  return (
    <div
      role="status"
      className="flex flex-wrap items-center justify-between gap-x-6 gap-y-2 animate-rise"
    >
      <div className="min-w-0">
        <p className="flex flex-wrap items-center gap-2 font-semibold text-ink">
          <span className="inline-flex text-ok">
            <IconCheck size={16} />
          </span>
          Décision enregistrée
          {meta ? (
            <span className="inline-flex items-center gap-1.5 font-normal">
              <VerdictMark value={meta.key} />
              <span style={{ color: meta.color }}>{meta.label}</span>
            </span>
          ) : null}
        </p>
        <p className="text-sm text-muted">
          {decision.id === -1
            ? "Inscrite dans le journal d'audit et dans la mémoire du système."
            : `Tranché le ${formatDateTimePrecise(decision.createdAt)}${
                decision.analyst ? ` par ${decision.analyst}` : ""
              }, inscrit au journal d'audit.`}
          {decision.comment ? ` « ${decision.comment} »` : ""}
        </p>
      </div>

      <Button size="md" variant="outline" onClick={onEdit} icon={<IconPencil size={15} />}>
        Modifier ma décision
      </Button>
    </div>
  );
}

function FeedbackError({ error }: { error: ApiError }) {
  if (error.isNotFound) {
    return (
      <Callout tone="high" title="Décision impossible à enregistrer pour ce cas" role="alert">
        <p className="measure">
          Le backend n&apos;a pas d&apos;entrée en mémoire pour ce cas, il ne peut donc pas y
          rattacher la décision. C&apos;est une limite connue : seuls les cas analysés depuis la
          mise en service de la mémoire vectorielle en ont une. Votre jugement n&apos;est pas en
          cause, et rien n&apos;a été écrit.
        </p>
      </Callout>
    );
  }

  return (
    <Callout tone="critical" title="La décision n'a pas été enregistrée" role="alert">
      <p className="measure">{error.message} Rien n&apos;a été écrit : vous pouvez réessayer.</p>
    </Callout>
  );
}
