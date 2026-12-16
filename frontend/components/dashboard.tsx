"use client";

import Link from "next/link";
import * as React from "react";

import {
  ApiError,
  getRunStatus,
  getStats,
  listCases,
  startRun,
  stopRun,
  type CaseSummary,
  type RunStatus,
  type Stats,
} from "@/lib/api";
import {
  SEVERITY_ORDER,
  VERDICT_CHOICES,
  caseStatus,
  cleanRuleName,
  formatConfidence,
  formatDateTime,
  insightFromSummary,
  severityRank,
  verdict as verdictMeta,
} from "@/lib/domain";

import { CollectorPanel } from "./collector-panel";
import { ModelPicker } from "./model-picker";
import { EvaluationPanel } from "./evaluation-panel";
import { Distribution, Figure, type DistributionRow } from "./figures";
import { IconCheck, IconRefresh, IconSearch, IconWarning } from "./icons";
import { SeverityTag, VerdictMark } from "./marks";
import { Button, Callout, ErrorState, Section, Skeleton } from "./primitives";

const POLL_ACTIF = 3000;

export function Dashboard() {
  const [stats, setStats] = React.useState<Stats | null>(null);
  const [cases, setCases] = React.useState<CaseSummary[] | null>(null);
  const [statut, setStatut] = React.useState<RunStatus | null>(null);
  const [erreur, setErreur] = React.useState<ApiError | null>(null);
  const [action, setAction] = React.useState<"start" | "stop" | null>(null);
  const [conflit, setConflit] = React.useState<string | null>(null);
  const [cle, setCle] = React.useState(0);
  const [modele, setModele] = React.useState<string | null>(null);

  const charger = React.useCallback(async (signal?: AbortSignal) => {
    const [s, c, r] = await Promise.all([
      getStats(signal),
      listCases(signal),
      getRunStatus(signal),
    ]);
    if (signal?.aborted) return;
    setStats(s);
    setCases(c);
    setStatut(r);
    setErreur(null);
  }, []);

  React.useEffect(() => {
    const controleur = new AbortController();
    (async () => {
      try {
        await charger(controleur.signal);
      } catch (cause) {
        if (controleur.signal.aborted) return;
        setErreur(cause instanceof ApiError ? cause : new ApiError(0, null, String(cause)));
      }
    })();
    return () => controleur.abort();
  }, [charger, cle]);

  const enCours = statut?.running ?? false;
  React.useEffect(() => {
    if (!enCours) return;
    const controleur = new AbortController();
    const timer = setInterval(() => {
      charger(controleur.signal).catch(() => {
      });
    }, POLL_ACTIF);
    return () => {
      controleur.abort();
      clearInterval(timer);
    };
  }, [enCours, charger]);

  async function lancer(replay: boolean) {
    setAction("start");
    setConflit(null);
    try {
      await startRun(replay, modele);
      await charger();
    } catch (cause) {
      setConflit(cause instanceof ApiError ? cause.message : String(cause));
    } finally {
      setAction(null);
    }
  }

  async function arreter() {
    setAction("stop");
    try {
      await stopRun();
      await charger();
    } catch (cause) {
      setConflit(cause instanceof ApiError ? cause.message : String(cause));
    } finally {
      setAction(null);
    }
  }

  if (erreur) {
    return (
      <Cadre>
        <ErrorState
          title="Impossible de charger le poste de triage"
          message={erreur.message}
          hint={
            erreur.isOffline
              ? "Démarrer le backend : docker compose up -d, puis uvicorn app.main:app --port 8000"
              : undefined
          }
          onRetry={() => setCle((k) => k + 1)}
        />
      </Cadre>
    );
  }

  if (!stats || !cases || !statut) {
    return (
      <Cadre>
        <div className="space-y-6">
          <Skeleton className="h-20 w-full" />
          <Skeleton className="h-32 w-full max-w-2xl" />
        </div>
      </Cadre>
    );
  }

  const file = statut.queue;
  const aRevoir = cases.filter(
    (c) => !caseStatus(c.status).pending && !insightFromSummary(c).reviewed,
  );
  const gravesARevoir = [...aRevoir]
    .sort(
      (a, b) =>
        severityRank(b.severity) - severityRank(a.severity) ||
        (Date.parse(b.last_seen) || 0) - (Date.parse(a.last_seen) || 0),
    )
    .slice(0, 6);

  return (
    <Cadre onReload={() => setCle((k) => k + 1)}>
      <div className="space-y-9">
        <CollectorPanel onCollected={() => setCle((k) => k + 1)} />

        <Section
          id="pilotage"
          title="File d'analyse"
          aside={statut.run ? `run ${statut.run.run_id}` : undefined}
        >
          <div className="space-y-4">
            <div className="flex flex-wrap items-end justify-between gap-x-8 gap-y-5">
              <dl className="flex flex-wrap gap-x-10 gap-y-4">
                <Figure label="En attente d'analyse" value={file.pending} />
                <Figure
                  label="En cours d'analyse"
                  value={file.analyzing}
                  icon={file.analyzing > 0 ? <IconSearch size={13} /> : undefined}
                />
                <Figure
                  label="À revoir par un analyste"
                  value={aRevoir.length}
                  tone={aRevoir.length > 0 ? "accent" : "ok"}
                />
              </dl>

              <div className="flex flex-wrap items-end gap-3">
                {!enCours ? (
                  <ModelPicker value={modele} onChange={setModele} disabled={action !== null} />
                ) : null}
                {enCours ? (
                  <>
                    <Button
                      size="lg"
                      variant="outline"
                      loading={action === "stop"}
                      onClick={arreter}
                    >
                      Arrêter après ce cas
                    </Button>
                    <Link href="/live" className="no-underline">
                      <Button size="lg" variant="solid" icon={<IconSearch size={15} />}>
                        Suivre en direct
                      </Button>
                    </Link>
                  </>
                ) : (
                  <>
                    <Button
                      size="lg"
                      variant="solid"
                      loading={action === "start"}
                      disabled={file.pending === 0}
                      onClick={() => lancer(false)}
                    >
                      {file.pending === 0
                        ? "Aucun cas en attente"
                        : `Lancer l'analyse — ${file.pending} cas`}
                    </Button>
                    <Button
                      size="md"
                      variant="quiet"
                      loading={action === "start"}
                      onClick={() => lancer(true)}
                      title="Remet tous les cas en attente, y compris ceux déjà analysés, et relance depuis le début."
                    >
                      Rejouer toute la file
                    </Button>
                  </>
                )}
              </div>
            </div>

            {conflit ? (
              <Callout tone="high" title="Le run n'a pas pu être lancé" role="alert">
                <p className="measure">{conflit}</p>
              </Callout>
            ) : null}

            {statut.run ? <EtatRun statut={statut} /> : null}
          </div>
        </Section>

        <Section id="volumes" title="Volumes">
          <dl className="flex flex-wrap gap-x-10 gap-y-4">
            <Figure label="Alertes ingérées" value={stats.total_alerts} />
            <Figure
              label="Cas après déduplication"
              value={stats.total_cases}
              note={ratio(stats.total_alerts, stats.total_cases)}
            />
            <Figure
              label="Tranchés par un analyste"
              value={stats.human?.reviewed ?? 0}
              tone={(stats.human?.reviewed ?? 0) > 0 ? "ok" : "default"}
              icon={<IconCheck size={13} />}
              note={accord(stats)}
            />
          </dl>
        </Section>

        <Section id="gravite" title="Répartition par gravité" aside={`${stats.total_cases} cas`}>
          <Distribution
            total={stats.total_cases}
            rows={SEVERITY_ORDER.map<DistributionRow>((meta) => ({
              key: meta.key,
              label: <SeverityTag value={meta.key} />,
              count: stats.by_severity?.[meta.key] ?? 0,
              color: meta.color,
            }))}
          />
        </Section>

        <Section id="verdicts" title="Répartition par verdict de l'agent">
          {stats.by_verdict && Object.keys(stats.by_verdict).length > 0 ? (
            <Distribution
              total={Object.values(stats.by_verdict).reduce((a, b) => a + b, 0)}
              rows={VERDICT_CHOICES.map<DistributionRow>((meta) => ({
                key: meta.key,
                label: (
                  <span className="inline-flex items-center gap-1.5">
                    <VerdictMark value={meta.key} />
                    <span style={{ color: meta.color }}>{meta.label}</span>
                  </span>
                ),
                count: stats.by_verdict?.[meta.key] ?? 0,
                color: meta.color,
              }))}
            />
          ) : (
            <p className="measure text-muted">
              Aucun cas analysé pour l&apos;instant. Lancez l&apos;analyse ci-dessus pour que
              l&apos;agent traite la file.
            </p>
          )}
        </Section>

        <EvaluationPanel />

        <Section
          id="a-revoir"
          title="À revoir en priorité"
          aside={aRevoir.length > gravesARevoir.length ? `${aRevoir.length} au total` : undefined}
        >
          {gravesARevoir.length === 0 ? (
            <p className="measure text-muted">
              Rien n&apos;attend de revue humaine. Tous les cas analysés ont été tranchés.
            </p>
          ) : (
            <ul className="divide-y divide-line">
              {gravesARevoir.map((c) => (
                <li key={c.id}>
                  <Link
                    href={`/cases/${c.id}`}
                    className="flex flex-wrap items-center gap-x-4 gap-y-1 py-2.5 no-underline transition-colors duration-[var(--dur-fast)] hover:bg-surface"
                  >
                    <SeverityTag value={c.severity} />
                    <span className="min-w-0 flex-1 truncate font-medium text-ink">
                      {cleanRuleName(c.rule_name)}
                    </span>
                    {c.verdict ? (
                      <span className="inline-flex items-center gap-1.5 text-sm">
                        <VerdictMark value={c.verdict} />
                        <span className="text-ink">{verdictMeta(c.verdict).short}</span>
                        <span className="text-faint tnum">{formatConfidence(c.confidence)}</span>
                      </span>
                    ) : null}
                    <span className="text-sm text-muted tnum">{formatDateTime(c.last_seen)}</span>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </Section>
      </div>
    </Cadre>
  );
}


function EtatRun({ statut }: { statut: RunStatus }) {
  const run = statut.run!;
  const total = Math.max(run.queued_at_start, run.processed);
  const part = total > 0 ? Math.round((run.processed / total) * 100) : 0;

  if (run.status === "failed") {
    return (
      <Callout tone="critical" role="alert" icon={<IconWarning size={18} />} title="Le run a échoué">
        <p className="measure mono text-sm">{run.error}</p>
        <p className="measure mt-1.5">
          Les cas déjà traités gardent leur verdict. Les autres sont restés en attente et seront
          repris au prochain lancement.
        </p>
      </Callout>
    );
  }

  return (
    <div className="rounded-md border border-line bg-surface px-4 py-3">
      <div className="flex flex-wrap items-baseline justify-between gap-3">
        <p className="text-ink">
          {statut.running ? (
            <>
              Analyse en cours —{" "}
              <span className="tnum">{run.processed}</span> cas traité
              {run.processed > 1 ? "s" : ""} sur <span className="tnum">{total}</span>
              {run.current_case_id ? (
                <>
                  {" "}
                  · cas courant{" "}
                  <Link href={`/cases/${run.current_case_id}`} className="text-accent">
                    #{run.current_case_id}
                  </Link>
                </>
              ) : null}
            </>
          ) : (
            <>
              Dernier run {libelleStatut(run.status)} — <span className="tnum">{run.processed}</span>{" "}
              cas traité{run.processed > 1 ? "s" : ""}
            </>
          )}
        </p>
        <p className="text-xs text-muted tnum">
          {statut.running ? `${part} %` : formatDateTime(run.finished_at ?? run.started_at)}
        </p>
      </div>

      {statut.running ? (
        <div className="mt-2 h-1.5 w-full overflow-hidden rounded-sm bg-raised">
          <div
            className="h-full rounded-sm bg-accent transition-[width] duration-[var(--dur)]"
            style={{ width: `${Math.max(part, 3)}%` }}
          />
        </div>
      ) : null}
    </div>
  );
}

const libelleStatut = (statut: string): string =>
  ({ finished: "terminé", stopped: "arrêté", failed: "en échec", running: "en cours" })[statut] ??
  statut;

function Cadre({ children, onReload }: { children: React.ReactNode; onReload?: () => void }) {
  return (
    <div className="mx-auto max-w-[1120px] px-4 py-6">
      <div className="mb-6 flex flex-wrap items-baseline justify-between gap-3">
        <h1 className="text-xl font-semibold tracking-tight">Poste de triage</h1>
        {onReload ? (
          <Button size="sm" onClick={onReload} icon={<IconRefresh size={14} />}>
            Actualiser
          </Button>
        ) : null}
      </div>
      {children}
    </div>
  );
}

function ratio(alertes: number, cas: number): string | undefined {
  if (!alertes || !cas || cas > alertes) return undefined;
  const r = alertes / cas;
  return `${r.toFixed(1)} alerte${r >= 2 ? "s" : ""} par cas en moyenne`;
}

function accord(stats: Stats): string | undefined {
  const h = stats.human;
  if (!h || h.reviewed === 0) return undefined;
  if (h.reviewed < 5) {
    return `dont ${h.agreed} en accord avec l'agent — trop peu pour un taux`;
  }
  return `${Math.round((h.agreed / h.reviewed) * 100)} % d'accord avec l'agent`;
}
