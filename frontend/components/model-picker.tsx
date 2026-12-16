"use client";

import * as React from "react";

import { listModels, type ModelInfo } from "@/lib/api";

export function ModelPicker({
  value,
  onChange,
  disabled,
  id = "modele",
}: {
  value: string | null;
  onChange: (model: string | null) => void;
  disabled?: boolean;
  id?: string;
}) {
  const [modeles, setModeles] = React.useState<ModelInfo[] | null>(null);
  const [defaut, setDefaut] = React.useState<string | null>(null);
  const [erreur, setErreur] = React.useState(false);

  React.useEffect(() => {
    const controleur = new AbortController();
    (async () => {
      try {
        const r = await listModels(controleur.signal);
        if (controleur.signal.aborted) return;
        setModeles(r.models);
        setDefaut(r.default);
      } catch {
        if (!controleur.signal.aborted) setErreur(true);
      }
    })();
    return () => controleur.abort();
  }, []);

  if (erreur) {
    return (
      <p className="text-xs text-faint">
        Catalogue des modèles indisponible — le modèle configuré sera utilisé.
      </p>
    );
  }

  const choisi = modeles?.find((m) => m.id === (value ?? defaut));

  return (
    <div className="min-w-[248px]">
      <label htmlFor={id} className="text-xs text-muted">
        Modèle de l&apos;enquête
      </label>
      <select
        id={id}
        value={value ?? defaut ?? ""}
        disabled={disabled || !modeles}
        onChange={(event) => {
          const v = event.target.value;
          onChange(v === defaut ? null : v);
        }}
        className="mt-1 block w-full rounded-md border border-line-strong bg-raised px-2.5 py-2 text-sm text-ink disabled:opacity-60"
      >
        {!modeles ? (
          <option>chargement…</option>
        ) : (
          modeles.map((m) => (
            <option key={m.id} value={m.id}>
              {m.id}
              {m.tpm ? ` — ${formatMilliers(m.tpm)} jetons/min` : ""}
              {m.id === defaut ? " (par défaut)" : ""}
            </option>
          ))
        )}
      </select>

      {choisi ? <NoteModele modele={choisi} /> : null}
    </div>
  );
}

function NoteModele({ modele }: { modele: ModelInfo }) {
  const large = (modele.tpm ?? 0) >= 20_000;

  return (
    <p className="mt-1 text-xs">
      {modele.tpm === null ? (
        <span className="text-faint">Plafond par minute inconnu.</span>
      ) : large ? (
        <span className="text-ok">
          Plafond confortable — tient les enquêtes longues.
        </span>
      ) : (
        <span className="text-high">
          Plafond serré — une enquête de plus de quelques étapes peut échouer en
          cours de route.
        </span>
      )}
      {modele.reasoning ? (
        <span className="text-faint">
          {" "}
          Modèle à raisonnement : meilleure qualité, plus de jetons consommés.
        </span>
      ) : null}
    </p>
  );
}

function formatMilliers(n: number): string {
  return n >= 1000 ? `${Math.round(n / 1000)} k` : String(n);
}
