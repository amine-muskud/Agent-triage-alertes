"use client";

import * as React from "react";

import {
  ApiError,
  collectOnce,
  getCollectStatus,
  startCollector,
  stopCollector,
  type CollectResult,
  type CollectStatus,
} from "@/lib/api";
import { formatDateTime } from "@/lib/domain";

import { Figure } from "./figures";
import { IconRefresh, IconWarning } from "./icons";
import { Button, Callout, Section, Skeleton } from "./primitives";

export function CollectorPanel({ onCollected }: { onCollected?: () => void }) {
  const [statut, setStatut] = React.useState<CollectStatus | null>(null);
  const [erreur, setErreur] = React.useState<string | null>(null);
  const [action, setAction] = React.useState<"once" | "start" | "stop" | null>(null);
  const [dernierePasse, setDernierePasse] = React.useState<CollectResult | null>(null);

  const charger = React.useCallback(async (signal?: AbortSignal) => {
    const s = await getCollectStatus(signal);
    if (signal?.aborted) return;
    setStatut(s);
  }, []);

  React.useEffect(() => {
    const controleur = new AbortController();
    (async () => {
      try {
        await charger(controleur.signal);
      } catch (cause) {
        if (controleur.signal.aborted) return;
        setErreur(cause instanceof ApiError ? cause.message : String(cause));
      }
    })();
    return () => controleur.abort();
  }, [charger]);

  const enCours = statut?.running ?? false;
  React.useEffect(() => {
    if (!enCours) return;
    const controleur = new AbortController();
    const timer = setInterval(() => {
      charger(controleur.signal).catch(() => {
      });
    }, 4000);
    return () => {
      controleur.abort();
      clearInterval(timer);
    };
  }, [enCours, charger]);

  async function verifier() {
    setAction("once");
    setErreur(null);
    try {
      const { result } = await collectOnce();
      setDernierePasse(result);
      await charger();
      if (result.new_alerts > 0) onCollected?.();
    } catch (cause) {
      setErreur(cause instanceof ApiError ? cause.message : String(cause));
    } finally {
      setAction(null);
    }
  }

  async function basculer(demarrer: boolean) {
    setAction(demarrer ? "start" : "stop");
    setErreur(null);
    try {
      if (demarrer) await startCollector();
      else await stopCollector();
      await charger();
    } catch (cause) {
      setErreur(cause instanceof ApiError ? cause.message : String(cause));
    } finally {
      setAction(null);
    }
  }

  if (!statut) {
    return (
      <Section id="collecte" title="Collecte depuis le SIEM">
        <Skeleton className="h-16 w-full max-w-xl" />
      </Section>
    );
  }

  const boucle = statut.collector;
  const passe = dernierePasse ?? boucle?.last_result ?? null;

  return (
    <Section
      id="collecte"
      title="Collecte depuis le SIEM"
      aside={
        enCours
          ? `en continu · toutes les ${boucle?.interval_seconds ?? 60} s`
          : "à l'arrêt"
      }
    >
      <div className="space-y-4">
        <div className="flex flex-wrap items-end justify-between gap-x-8 gap-y-5">
          <dl className="flex flex-wrap gap-x-10 gap-y-4">
            <Figure
              label="Passes effectuées"
              value={boucle?.polls ?? 0}
              note={
                boucle?.last_poll_at
                  ? `dernière à ${formatDateTime(boucle.last_poll_at)}`
                  : "aucune depuis le démarrage de l'API"
              }
            />
            <Figure
              label="Alertes entrées"
              value={boucle?.total_new_alerts ?? 0}
              tone={(boucle?.total_new_alerts ?? 0) > 0 ? "accent" : "default"}
            />
            <Figure
              label="Cas créés"
              value={boucle?.total_new_cases ?? 0}
              note="après déduplication"
            />
          </dl>

          <div className="flex flex-wrap items-center gap-2">
            <Button
              size="lg"
              variant={enCours ? "outline" : "solid"}
              loading={action === "start" || action === "stop"}
              onClick={() => basculer(!enCours)}
            >
              {enCours ? "Arrêter la collecte" : "Collecter en continu"}
            </Button>
            <Button
              size="md"
              variant="quiet"
              loading={action === "once"}
              onClick={verifier}
              icon={<IconRefresh size={15} />}
              title="Interroge le SIEM une seule fois, tout de suite."
            >
              Vérifier maintenant
            </Button>
          </div>
        </div>

        <p className="measure text-sm text-muted">
          La prochaine passe demandera au SIEM ce qui est arrivé depuis le{" "}
          <span className="text-ink tnum">{formatDateTime(statut.next_since)}</span>{" "}
          <span className="text-faint">({statut.next_since_origin})</span>. Les alertes
          antérieures sont déjà en base : les redemander ne créerait pas de doublon, mais
          n&apos;apprendrait rien.
        </p>

        {erreur ? (
          <Callout tone="high" title="La collecte a échoué" role="alert">
            <p className="measure">{erreur}</p>
          </Callout>
        ) : null}

        {boucle?.error && !erreur ? (
          <Callout
            tone={boucle.status === "failed" ? "critical" : "high"}
            title={
              boucle.status === "failed"
                ? "Collecte interrompue : le SIEM ne répond plus"
                : "Le SIEM n'a pas répondu à la dernière passe"
            }
            role="alert"
          >
            <p className="measure">
              {boucle.error}
              {boucle.status === "failed"
                ? " La boucle s'est arrêtée après plusieurs échecs consécutifs plutôt que de continuer à interroger un SIEM hors service. Relancez-la une fois la connexion rétablie."
                : " La boucle continue : la passe suivante réessaiera."}
            </p>
          </Callout>
        ) : null}

        {passe ? <ResultatPasse passe={passe} /> : null}
      </div>
    </Section>
  );
}

function ResultatPasse({ passe }: { passe: CollectResult }) {
  if (passe.error) {
    return (
      <p className="flex items-start gap-2 text-sm text-muted">
        <span className="mt-0.5 shrink-0 text-high">
          <IconWarning size={14} />
        </span>
        <span className="measure">Dernière passe en échec : {passe.error}</span>
      </p>
    );
  }

  if (passe.fetched === 0) {
    return (
      <p className="measure text-sm text-muted">
        Dernière passe : le SIEM n&apos;a renvoyé aucune alerte sur cette fenêtre.
      </p>
    );
  }

  return (
    <p className="measure text-sm text-muted">
      Dernière passe : <span className="text-ink tnum">{passe.fetched}</span>{" "}
      {passe.fetched > 1 ? "alertes renvoyées" : "alerte renvoyée"} par le SIEM,{" "}
      {passe.new_alerts === 0 ? (
        <>toutes déjà connues — rien de nouveau dans la file.</>
      ) : (
        <>
          dont <span className="text-ink tnum">{passe.new_alerts}</span>{" "}
          {passe.new_alerts > 1 ? "inconnues" : "inconnue"}
          {passe.duplicates > 0 ? ` et ${passe.duplicates} déjà en base` : ""}.{" "}
          <span className="text-ink">
            {passe.new_cases > 0
              ? `${passe.new_cases} ${passe.new_cases > 1 ? "nouveaux cas" : "nouveau cas"}`
              : "Aucun nouveau cas"}
          </span>
          {passe.attached > 0
            ? `, ${passe.attached} ${
                passe.attached > 1 ? "rattachées" : "rattachée"
              } à un cas existant par empreinte.`
            : "."}
        </>
      )}
    </p>
  );
}
