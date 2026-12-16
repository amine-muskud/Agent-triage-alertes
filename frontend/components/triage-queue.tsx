"use client";

import Link from "next/link";
import * as React from "react";

import { ApiError, listCases, type CaseSummary } from "@/lib/api";
import {
  FILTRES_VIDES,
  caseStatus,
  filtrerCas,
  filtresActifs,
  insightFromSummary,
  cleanRuleName,
  formatConfidence,
  formatDateTime,
  formatRelative,
  severity,
  severityRank,
  verdict,
  type CaseInsight,
  type FiltresFile,
} from "@/lib/domain";

import { IconCheck, IconRefresh, IconShield } from "./icons";
import { CaseOccurrences } from "./case-occurrences";
import { QueueFilters } from "./queue-filters";
import { SeverityTag, VerdictMark } from "./marks";
import { Button, EmptyState, ErrorState, Skeleton } from "./primitives";


type LoadState = "loading" | "ready" | "error";

export function TriageQueue() {
  const [cases, setCases] = React.useState<CaseSummary[]>([]);
  const [state, setState] = React.useState<LoadState>("loading");
  const [error, setError] = React.useState<ApiError | null>(null);
  const [reloadKey, setReloadKey] = React.useState(0);
  const [now, setNow] = React.useState<number | null>(null);
  const [filtres, setFiltres] = React.useState<FiltresFile>(FILTRES_VIDES);

  React.useEffect(() => {
    const controller = new AbortController();

    (async () => {
      try {
        const rows = await listCases(controller.signal);
        if (controller.signal.aborted) return;

        setCases(rows);
        setNow(Date.now());
        setState("ready");
        setError(null);
      } catch (cause) {
        if (controller.signal.aborted) return;
        setError(cause instanceof ApiError ? cause : new ApiError(0, null, String(cause)));
        setState("error");
      }
    })();

    return () => controller.abort();
  }, [reloadKey]);

  const filtres_ = React.useMemo(() => filtrerCas(cases, filtres), [cases, filtres]);

  const sorted = React.useMemo(
    () =>
      [...filtres_].sort(
        (a, b) =>
          severityRank(b.severity) - severityRank(a.severity) ||
          (Date.parse(b.last_seen) || 0) - (Date.parse(a.last_seen) || 0),
      ),
    [filtres_],
  );

  const counts = React.useMemo(() => {
    let awaiting = 0;
    let toReview = 0;
    let reviewed = 0;
    for (const item of sorted) {
      if (caseStatus(item.status).pending) awaiting += 1;
      else if (insightFromSummary(item).reviewed) reviewed += 1;
      else toReview += 1;
    }
    return { awaiting, toReview, reviewed };
  }, [sorted]);

  const tableRef = React.useRef<HTMLTableElement>(null);

  const onKeyDown = React.useCallback((event: React.KeyboardEvent<HTMLTableElement>) => {
    const key = event.key;
    const isNext = key === "j" || key === "ArrowDown";
    const isPrev = key === "k" || key === "ArrowUp";
    if (!isNext && !isPrev && key !== "Home" && key !== "End") return;

    const links = Array.from(
      tableRef.current?.querySelectorAll<HTMLAnchorElement>("a[data-row-link]") ?? [],
    );
    if (links.length === 0) return;

    event.preventDefault();
    const index = links.indexOf(document.activeElement as HTMLAnchorElement);

    let target = 0;
    if (key === "Home") target = 0;
    else if (key === "End") target = links.length - 1;
    else if (index === -1) target = isNext ? 0 : links.length - 1;
    else target = Math.min(links.length - 1, Math.max(0, index + (isNext ? 1 : -1)));

    links[target]?.focus();
  }, []);


  if (state === "error" && error) {
    return (
      <Shell>
        <ErrorState
          title="Impossible de charger la file"
          message={error.message}
          hint={
            error.isOffline
              ? "Démarrer le backend : docker compose up -d, puis uvicorn app.main:app --reload --port 8000"
              : undefined
          }
          onRetry={() => setReloadKey((key) => key + 1)}
        />
      </Shell>
    );
  }

  if (state === "loading") {
    return (
      <Shell>
        <QueueSkeleton />
      </Shell>
    );
  }

  if (sorted.length === 0) {
    const masques = filtresActifs(filtres) && cases.length > 0;
    return (
      <Shell>
        {masques ? (
          <QueueFilters
            filtres={filtres}
            onChange={setFiltres}
            total={cases.length}
            affiches={0}
          />
        ) : null}
        <EmptyState
          title={masques ? "Aucun cas ne correspond à ces filtres" : "Aucun cas dans la file"}
          message={
            masques
              ? `La file contient ${cases.length} cas, mais aucun ne satisfait les critères retenus. Élargissez-les ou effacez-les pour retrouver l'historique complet.`
              : "Rien à trier pour ce client. Les nouveaux cas apparaissent ici dès que la collecte les remonte et que l'étage de déduplication les a regroupés."
          }
        >
          {masques ? (
            <Button onClick={() => setFiltres(FILTRES_VIDES)}>Effacer les filtres</Button>
          ) : (
            <Button onClick={() => setReloadKey((key) => key + 1)} icon={<IconRefresh size={15} />}>
              Actualiser
            </Button>
          )}
        </EmptyState>
      </Shell>
    );
  }

  return (
    <Shell
      summary={
        <>
          <Count
            value={sorted.length}
            label={filtresActifs(filtres) ? `cas sur ${cases.length}` : "cas"}
          />
          <Separator />
          <Count value={counts.toReview} label="à revoir" emphasis={counts.toReview > 0} />
          <Separator />
          <Count value={counts.awaiting} label="en attente d'analyse" />
          {counts.reviewed > 0 ? (
            <>
              <Separator />
              <Count value={counts.reviewed} label={counts.reviewed > 1 ? "revus" : "revu"} />
            </>
          ) : null}
        </>
      }
      action={
        <Button size="sm" onClick={() => setReloadKey((key) => key + 1)} icon={<IconRefresh size={14} />}>
          Actualiser
        </Button>
      }
    >
      <QueueFilters
        filtres={filtres}
        onChange={setFiltres}
        total={cases.length}
        affiches={sorted.length}
      />

      <div className="overflow-x-auto">
      <table
        ref={tableRef}
        onKeyDown={onKeyDown}
        className="w-full min-w-[960px] border-collapse text-left"
      >
        <caption className="sr-only">
          Cas de sécurité triés par gravité décroissante puis par date. Utiliser les flèches ou
          les touches j et k pour parcourir, Entrée pour ouvrir un cas.
        </caption>
        <colgroup>
          <col className="w-[132px]" />
          <col />
          <col className="w-[186px]" />
          <col className="w-[70px]" />
          <col className="w-[160px]" />
          <col className="w-[148px]" />
        </colgroup>
        <thead>
          <tr className="border-b border-line text-xs text-muted">
            <th scope="col" className="py-2 pl-3 pr-2 font-medium">Gravité</th>
            <th scope="col" className="px-2 py-2 font-medium">Règle déclenchée</th>
            <th scope="col" className="px-2 py-2 font-medium">Verdict de l&apos;agent</th>
            <th scope="col" className="px-2 py-2 text-right font-medium">Occur.</th>
            <th scope="col" className="px-2 py-2 font-medium">Vu en dernier</th>
            <th scope="col" className="px-2 py-2 pr-3 font-medium">Suivi</th>
          </tr>
        </thead>
        <tbody>
          {sorted.map((item) => (
            <Row key={item.id} item={item} insight={insightFromSummary(item)} now={now} />
          ))}
        </tbody>
      </table>
      </div>

      <p className="mt-4 text-xs text-faint">
        Historique complet, aucun filtre de date appliqué. Verdicts, décisions analyste et
        garde-fous déclenchés viennent de la même requête que la liste — rien n&apos;est
        chargé après coup, rien ne s&apos;affiche en différé.
      </p>
    </Shell>
  );
}


function Row({
  item,
  insight,
  now,
}: {
  item: CaseSummary;
  insight: CaseInsight;
  now: number | null;
}) {
  const status = caseStatus(item.status);
  const rule = cleanRuleName(item.rule_name) || item.rule_name || `Cas ${item.id}`;
  const [deplie, setDeplie] = React.useState(false);
  const multiple = item.occurrence_count > 1;

  return (
    <>
    <tr
      className="relative border-b border-line transition-[filter] duration-[var(--dur-fast)] hover:brightness-125 focus-within:brightness-125"
      style={{ background: fondLigne(item.severity) }}
    >
      <td className="py-2 pl-3 pr-2 align-middle">
        <SeverityTag value={item.severity} />
      </td>

      <td className="px-2 py-2 align-middle">
        <Link
          href={`/cases/${item.id}`}
          data-row-link
          className="font-medium no-underline after:absolute after:inset-0 after:content-['']"
        >
          {rule}
        </Link>
        <span className="ml-2 text-micro text-faint tnum">#{item.id}</span>
      </td>

      <td className="px-2 py-2 align-middle">
        <VerdictCell insight={insight} pending={status.pending} />
      </td>

      <td className="px-2 py-2 text-right align-middle tnum">
        {multiple ? (
          <button
            type="button"
            aria-expanded={deplie}
            aria-controls={`occurrences-${item.id}`}
            onClick={() => setDeplie((v) => !v)}
            title={`Déplier les ${item.occurrence_count} alertes regroupées sous ce cas`}
            className="relative z-10 inline-flex items-center gap-1 rounded-sm px-1 py-0.5 text-ink underline decoration-dotted underline-offset-2 hover:decoration-solid"
          >
            ×{item.occurrence_count}
            <span
              aria-hidden="true"
              className="text-micro text-faint transition-transform"
              style={{ transform: deplie ? "rotate(90deg)" : "none" }}
            >
              ▸
            </span>
          </button>
        ) : (
          <span className="text-faint" title="Une seule alerte : rien à déplier">
            —
          </span>
        )}
      </td>

      <td className="px-2 py-2 align-middle text-sm text-muted tnum">
        <span title={formatDateTime(item.last_seen)}>
          {now === null ? formatDateTime(item.last_seen) : formatRelative(item.last_seen, now)}
        </span>
      </td>

      <td className="px-2 py-2 pr-3 align-middle text-sm">
        <FollowUpCell pending={status.pending} insight={insight} />
      </td>
    </tr>

    {deplie ? (
      <tr className="border-b border-line" style={{ background: fondLigne(item.severity) }}>
        <td colSpan={6} className="px-3 pb-3 pt-0" id={`occurrences-${item.id}`}>
          <CaseOccurrences caseId={item.id} />
        </td>
      </tr>
    ) : null}
    </>
  );
}

function fondLigne(gravite: string | null | undefined): string {
  const meta = severity(gravite);
  const dosage: Record<string, string> = {
    critical: "10%",
    high: "6%",
    medium: "3.5%",
  };
  const part = dosage[meta.key];
  if (!part) return "transparent";
  return `color-mix(in oklch, var(--bg), ${meta.color} ${part})`;
}

function VerdictCell({ insight, pending }: { insight: CaseInsight; pending: boolean }) {
  if (pending) {
    return <span className="text-faint">Pas encore analysé</span>;
  }
  if (!insight.verdict) {
    return (
      <span className="text-faint" title="Ce cas est clôturé mais ne porte aucun verdict.">
        aucun verdict
      </span>
    );
  }

  return (
    <span className="inline-flex items-center gap-1.5">
      <VerdictMark value={insight.verdict} />
      <span className="font-medium" style={{ color: verdict(insight.verdict).color }}>
        {verdict(insight.verdict).short}
      </span>
      <span className="text-xs text-faint tnum">{formatConfidence(insight.confidence)}</span>
      {insight.overrideCount ? (
        <span
          className="inline-flex text-high"
          title={
            insight.overrideCount > 1
              ? `${insight.overrideCount} garde-fous déclenchés sur ce cas`
              : "Garde-fou déclenché sur ce cas"
          }
        >
          <IconShield size={13} />
        </span>
      ) : null}
    </span>
  );
}

function FollowUpCell({ pending, insight }: { pending: boolean; insight: CaseInsight }) {
  if (pending) {
    return <span className="text-muted">En attente d&apos;analyse</span>;
  }
  if (insight.reviewed) {
    return (
      <span className="inline-flex items-center gap-1.5 text-ok">
        <IconCheck size={14} />
        Revu
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 font-medium text-accent">
      <span
        aria-hidden="true"
        className="inline-block h-1.5 w-1.5 rounded-full bg-accent"
      />
      À revoir
    </span>
  );
}


function Shell({
  children,
  summary,
  action,
}: {
  children: React.ReactNode;
  summary?: React.ReactNode;
  action?: React.ReactNode;
}) {
  return (
    <div className="mx-auto max-w-[1400px] px-4 py-6">
      <div className="mb-5 flex flex-wrap items-baseline justify-between gap-3">
        <div className="flex flex-wrap items-baseline gap-3">
          <h1 className="text-xl font-semibold tracking-tight">File de triage</h1>
          {summary ? <p className="flex items-baseline gap-2 text-sm text-muted">{summary}</p> : null}
        </div>
        {action}
      </div>
      {children}
    </div>
  );
}

function Count({ value, label, emphasis }: { value: number; label: string; emphasis?: boolean }) {
  return (
    <span>
      <span className={`tnum ${emphasis ? "font-semibold text-ink" : ""}`}>{value}</span>{" "}
      <span>{label}</span>
    </span>
  );
}

const Separator = () => <span className="text-faint">·</span>;

function QueueSkeleton() {
  return (
    <div>
      <div className="flex gap-4 border-b border-line pb-2">
        <Skeleton className="h-3 w-16" />
        <Skeleton className="h-3 w-40" />
      </div>
      {Array.from({ length: 8 }).map((_, index) => (
        <div key={index} className="flex items-center gap-4 border-b border-line py-3">
          <Skeleton className="h-3.5 w-20" />
          <Skeleton className="h-3.5 flex-1 max-w-md" />
          <Skeleton className="h-3.5 w-24" />
          <Skeleton className="h-3.5 w-16" />
        </div>
      ))}
      <p className="sr-only" role="status">
        Chargement de la file de triage.
      </p>
    </div>
  );
}
