"use client";

import * as React from "react";

import {
  FILTRES_VIDES,
  SEVERITY_ORDER,
  VERDICT_CHOICES,
  filtresActifs,
  nombreFiltresActifs,
  type FiltresFile,
} from "@/lib/domain";

import { IconSearch } from "./icons";
import { SeverityTag, VerdictMark } from "./marks";
import { Button } from "./primitives";

export function QueueFilters({
  filtres,
  onChange,
  total,
  affiches,
}: {
  filtres: FiltresFile;
  onChange: (f: FiltresFile) => void;
  total: number;
  affiches: number;
}) {
  const [deplie, setDeplie] = React.useState(false);
  const actifs = filtresActifs(filtres);
  const nombre = nombreFiltresActifs(filtres);

  function basculer(champ: "gravites" | "verdicts" | "suivi", valeur: string) {
    const courant = filtres[champ];
    onChange({
      ...filtres,
      [champ]: courant.includes(valeur)
        ? courant.filter((v) => v !== valeur)
        : [...courant, valeur],
    });
  }

  return (
    <section aria-label="Recherche et filtres" className="mb-4">
      <div className="flex flex-wrap items-end gap-3">
        <div className="min-w-[260px] flex-1">
          <label htmlFor="recherche-file" className="text-xs text-muted">
            Rechercher une règle ou un numéro de cas
          </label>
          <div className="relative mt-1">
            <span
              aria-hidden="true"
              className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-faint"
            >
              <IconSearch size={14} />
            </span>
            <input
              id="recherche-file"
              type="search"
              value={filtres.recherche}
              onChange={(e) => onChange({ ...filtres, recherche: e.target.value })}
              placeholder="lsass, psexec, 21…"
              className="block w-full rounded-md border border-line-strong bg-raised py-2 pl-8 pr-2.5 text-base text-ink placeholder:text-faint"
            />
          </div>
        </div>

        <Button
          size="md"
          variant={deplie || actifs ? "outline" : "quiet"}
          onClick={() => setDeplie((v) => !v)}
          aria-expanded={deplie}
          aria-controls="filtres-file"
        >
          Filtres
          {nombre > 0 ? (
            <span className="ml-1.5 tnum text-accent">({nombre})</span>
          ) : null}
        </Button>

        {actifs ? (
          <Button size="md" variant="quiet" onClick={() => onChange(FILTRES_VIDES)}>
            Tout effacer
          </Button>
        ) : null}
      </div>

      {deplie ? (
        <div
          id="filtres-file"
          className="mt-3 grid gap-4 rounded-md border border-line bg-surface-2 p-3 sm:grid-cols-2 lg:grid-cols-4"
        >
          <Groupe titre="Gravité">
            {SEVERITY_ORDER.map((s) => (
              <Chip
                key={s.key}
                actif={filtres.gravites.includes(s.key)}
                onClick={() => basculer("gravites", s.key)}
              >
                <SeverityTag value={s.key} size="sm" />
              </Chip>
            ))}
          </Groupe>

          <Groupe titre="Verdict de l'agent">
            {VERDICT_CHOICES.map((v) => (
              <Chip
                key={v.key}
                actif={filtres.verdicts.includes(v.key)}
                onClick={() => basculer("verdicts", v.key)}
              >
                <span className="inline-flex items-center gap-1.5">
                  <VerdictMark value={v.key} />
                  <span style={{ color: v.color }}>{v.short}</span>
                </span>
              </Chip>
            ))}
            <Chip
              actif={filtres.verdicts.includes("pending")}
              onClick={() => basculer("verdicts", "pending")}
            >
              <span className="text-muted">Pas encore analysé</span>
            </Chip>
          </Groupe>

          <Groupe titre="Suivi">
            {[
              { cle: "a-revoir", libelle: "À revoir" },
              { cle: "revu", libelle: "Revu par un analyste" },
              { cle: "en-attente", libelle: "En attente d'analyse" },
            ].map((o) => (
              <Chip
                key={o.cle}
                actif={filtres.suivi.includes(o.cle)}
                onClick={() => basculer("suivi", o.cle)}
              >
                {o.libelle}
              </Chip>
            ))}
          </Groupe>

          <Groupe titre="Volume et période">
            <div className="w-full">
              <label htmlFor="occurrences-min" className="text-xs text-muted">
                Au moins N alertes agrégées
              </label>
              <input
                id="occurrences-min"
                type="number"
                min={0}
                step={1}
                value={filtres.occurrencesMin || ""}
                placeholder="0"
                onChange={(e) =>
                  onChange({
                    ...filtres,
                    occurrencesMin: Math.max(0, Number(e.target.value) || 0),
                  })
                }
                className="mt-1 block w-full rounded-md border border-line-strong bg-raised px-2.5 py-1.5 text-base text-ink tnum placeholder:text-faint"
              />
              <p className="mt-1 text-xs text-faint">
                Un cas répété est rarement anodin.
              </p>
            </div>

            <div className="mt-3 w-full">
              <label htmlFor="vu-depuis" className="text-xs text-muted">
                Vu depuis le
              </label>
              <input
                id="vu-depuis"
                type="date"
                value={filtres.vuDepuis}
                onChange={(e) => onChange({ ...filtres, vuDepuis: e.target.value })}
                className="mt-1 block w-full rounded-md border border-line-strong bg-raised px-2.5 py-1.5 text-base text-ink"
              />
              <p className="mt-1 text-xs text-faint">
                {filtres.vuDepuis
                  ? "Les cas antérieurs sont masqués."
                  : "Vide : tout l'historique, sans aucune borne."}
              </p>
            </div>
          </Groupe>
        </div>
      ) : null}

      {actifs ? (
        <p className="mt-2 text-xs text-muted tnum">
          {affiches} cas sur {total}
          <span className="text-faint">
            {" "}
            — {total - affiches} masqué{total - affiches > 1 ? "s" : ""} par les filtres
          </span>
        </p>
      ) : null}
    </section>
  );
}


function Groupe({ titre, children }: { titre: string; children: React.ReactNode }) {
  return (
    <fieldset className="min-w-0">
      <legend className="mb-1.5 text-xs font-medium text-muted">{titre}</legend>
      <div className="flex flex-wrap gap-1.5">{children}</div>
    </fieldset>
  );
}

function Chip({
  actif,
  onClick,
  children,
}: {
  actif: boolean;
  onClick: () => void;
  children: React.ReactNode;
}) {
  return (
    <button
      type="button"
      aria-pressed={actif}
      onClick={onClick}
      className={[
        "inline-flex items-center rounded-md border px-2 py-1 text-sm transition-colors",
        actif
          ? "border-accent bg-accent-tint text-ink"
          : "border-line bg-raised text-muted hover:border-line-strong hover:text-ink",
      ].join(" ")}
    >
      {children}
    </button>
  );
}
