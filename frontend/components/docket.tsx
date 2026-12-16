"use client";

import * as React from "react";



export function DocketSection({
  numero,
  titre,
  aside,
  children,
  id,
  className = "",
}: {
  numero?: string;
  titre: string;
  aside?: React.ReactNode;
  children: React.ReactNode;
  id?: string;
  className?: string;
}) {
  const titreId = id ? `${id}-titre` : undefined;

  return (
    <section
      id={id}
      aria-labelledby={titreId}
      className={`scroll-mt-20 md:grid md:grid-cols-[var(--gutter)_minmax(0,1fr)] md:gap-x-6 ${className}`}
    >
      <div className="mb-1.5 md:mb-0 md:pt-[0.45rem] md:text-right">
        {numero ? (
          <span className="mono text-sm font-semibold tnum text-accent">{numero}</span>
        ) : null}
      </div>

      <div className="min-w-0">
        <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1 border-b-2 border-line-strong pb-2">
          <h2 id={titreId} className="text-lg font-semibold tracking-tight text-ink">
            {titre}
          </h2>
          {aside ? <span className="text-xs text-muted">{aside}</span> : null}
        </div>
        <div className="pt-4">{children}</div>
      </div>
    </section>
  );
}


export function DocketRow({
  cote,
  children,
  className = "",
}: {
  cote: React.ReactNode;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <div
      className={`md:grid md:grid-cols-[var(--gutter)_minmax(0,1fr)] md:gap-x-6 ${className}`}
    >
      <div className="mb-1 md:mb-0 md:pt-0.5 md:text-right">{cote}</div>
      <div className="min-w-0">{children}</div>
    </div>
  );
}


export type Fait = { label: string; valeur: React.ReactNode; mono?: boolean };

export function DocketHead({
  cote,
  titre,
  statut,
  gravite,
  faits,
  classification,
}: {
  cote: string;
  titre: string;
  statut?: React.ReactNode;
  gravite?: React.ReactNode;
  faits: Fait[];
  classification?: string;
}) {
  return (
    <header className="print-keep">
      <div className="md:grid md:grid-cols-[var(--gutter)_minmax(0,1fr)] md:gap-x-6">
        <div className="md:pt-1 md:text-right">
          <span className="cote">{cote}</span>
        </div>

        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
            {gravite}
            {statut}
          </div>

          <h1 className="mt-2.5 text-xl font-semibold tracking-tight text-ink">{titre}</h1>

          {classification ? (
            <p className="cote mt-2 not-italic">{classification}</p>
          ) : null}
        </div>
      </div>

      <div className="mt-5 border-t border-line pt-4 md:grid md:grid-cols-[var(--gutter)_minmax(0,1fr)] md:gap-x-6">
        <div />
        <dl className="grid grid-cols-1 gap-x-8 gap-y-3 sm:grid-cols-2 lg:grid-cols-3">
          {faits.map((fait) => (
            <div key={fait.label} className="min-w-0">
              <dt className="text-xs text-muted">{fait.label}</dt>
              <dd className={`mt-0.5 text-ink ${fait.mono ? "mono break-all" : ""}`}>
                {fait.valeur}
              </dd>
            </div>
          ))}
        </dl>
      </div>
    </header>
  );
}


export function Exhibit({
  numero,
  intitule,
  horodatage,
  children,
}: {
  numero: number;
  intitule: React.ReactNode;
  horodatage?: string;
  children?: React.ReactNode;
}) {
  return (
    <DocketRow
      cote={<span className="cote">Pièce {numero}</span>}
      className="print-keep border-t border-line py-3 first:border-t-0 first:pt-0"
    >
      <div className="min-w-0">
        <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
          <div className="min-w-0">{intitule}</div>
          {horodatage ? (
            <span className="text-xs text-faint tnum whitespace-nowrap">{horodatage}</span>
          ) : null}
        </div>
        {children ? <div className="mt-2">{children}</div> : null}
      </div>
    </DocketRow>
  );
}


export function Conclusion({
  intitule,
  ton = "neutre",
  children,
}: {
  intitule: React.ReactNode;
  ton?: "neutre" | "critique" | "haute" | "ok";
  children: React.ReactNode;
}) {
  const bordure = {
    neutre: "var(--border-strong)",
    critique: "var(--sev-critical)",
    haute: "var(--sev-high)",
    ok: "var(--ok)",
  }[ton];

  return (
    <div
      className="print-keep rounded-md border px-4 py-3.5"
      style={{ borderColor: bordure, background: "var(--surface)" }}
    >
      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">{intitule}</div>
      <div className="mt-2">{children}</div>
    </div>
  );
}
