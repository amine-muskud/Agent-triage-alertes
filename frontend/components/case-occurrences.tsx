"use client";

import * as React from "react";

import { ApiError, getCase, type Alert } from "@/lib/api";
import {
  accessSummary,
  binaryName,
  extractEvidence,
  formatDateTimePrecise,
  type Evidence,
} from "@/lib/domain";

import { IconWarning } from "./icons";
import { Skeleton } from "./primitives";

export function CaseOccurrences({ caseId }: { caseId: number }) {
  const [alertes, setAlertes] = React.useState<Alert[] | null>(null);
  const [erreur, setErreur] = React.useState<string | null>(null);

  React.useEffect(() => {
    const controleur = new AbortController();
    (async () => {
      try {
        const detail = await getCase(caseId, controleur.signal);
        if (!controleur.signal.aborted) setAlertes(detail.alerts ?? []);
      } catch (cause) {
        if (controleur.signal.aborted) return;
        setErreur(cause instanceof ApiError ? cause.message : String(cause));
      }
    })();
    return () => controleur.abort();
  }, [caseId]);

  if (erreur) {
    return (
      <p className="flex items-start gap-2 py-2 text-sm text-muted">
        <span className="mt-0.5 shrink-0 text-high">
          <IconWarning size={14} />
        </span>
        <span className="measure">
          Les alertes de ce cas n&apos;ont pas pu être chargées : {erreur}
        </span>
      </p>
    );
  }

  if (!alertes) {
    return (
      <div className="space-y-1.5 py-2">
        <Skeleton className="h-3.5 w-full max-w-xl" />
        <Skeleton className="h-3.5 w-full max-w-lg" />
      </div>
    );
  }

  if (alertes.length === 0) {
    return (
      <p className="py-2 text-sm text-muted">
        Aucune alerte rattachée à ce cas.
      </p>
    );
  }

  const evenements = alertes
    .map(extractEvidence)
    .sort((a, b) => (Date.parse(a.timestamp) || 0) - (Date.parse(b.timestamp) || 0));

  return (
    <div className="py-1">
      <p className="mb-2 text-xs text-muted">
        {evenements.length} alerte{evenements.length > 1 ? "s" : ""} regroupée
        {evenements.length > 1 ? "s" : ""} sous ce cas par empreinte — même règle,
        mêmes entités signifiantes. Ce qui suit est ce qui les distingue.
      </p>

      <ol className="divide-y divide-line border-y border-line">
        {evenements.map((e, index) => (
          <li key={e.sourceId || index} className="py-2">
            <LigneAlerte evenement={e} rang={index + 1} />
          </li>
        ))}
      </ol>
    </div>
  );
}


function LigneAlerte({ evenement, rang }: { evenement: Evidence; rang: number }) {
  return (
    <div className="flex gap-3 text-sm">
      <span className="mono w-6 shrink-0 pt-0.5 text-right text-xs text-faint tnum">
        {rang}
      </span>

      <div className="min-w-0 flex-1">
        <p className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
          <span className="tnum text-muted">
            {formatDateTimePrecise(evenement.timestamp)}
          </span>
          <Detail evenement={evenement} />
        </p>

        <p className="mt-0.5 mono text-micro text-faint break-all">
          {evenement.sourceId || "identifiant SIEM absent"}
        </p>
      </div>
    </div>
  );
}

function Detail({ evenement }: { evenement: Evidence }) {
  if (evenement.kind === "process-access") {
    const masque = evenement.mask;
    return (
      <>
        <span className="mono text-ink">
          {binaryName(evenement.sourceImage) || "?"}
          <span className="text-faint"> → </span>
          {binaryName(evenement.targetImage) || "?"}
        </span>
        <span
          className={masque?.isMemoryRead ? "text-critical" : "text-muted"}
        >
          {accessSummary(masque)}
        </span>
        {masque ? (
          <span className="mono text-micro text-faint">{masque.raw}</span>
        ) : null}
      </>
    );
  }

  if (evenement.kind === "process-create") {
    return (
      <>
        <span className="mono text-ink">
          {binaryName(evenement.parentImage) || "?"}
          <span className="text-faint"> → </span>
          {binaryName(evenement.image) || "?"}
        </span>
        {evenement.commandLine ? (
          <span className="mono measure break-all text-micro text-muted">
            {evenement.commandLine.slice(0, 160)}
            {evenement.commandLine.length > 160 ? "…" : ""}
          </span>
        ) : null}
      </>
    );
  }

  return (
    <span className="text-muted">
      Événement {evenement.eventCode || "de type inconnu"}
      {evenement.reason ? (
        <span className="text-faint"> · {evenement.reason.slice(0, 120)}</span>
      ) : null}
    </span>
  );
}
