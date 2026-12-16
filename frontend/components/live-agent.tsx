"use client";

import Link from "next/link";
import * as React from "react";

import {
  ApiError,
  getRunStatus,
  listCases,
  openStream,
  stopRun,
  type RunStatus,
  type StreamEvent,
} from "@/lib/api";
import {
  cleanRuleName,
  formatConfidence,
  formatDateTime,
  formatDateTimePrecise,
  toolLabel,
  verdict as verdictMeta,
} from "@/lib/domain";

import { IconFlag, IconSearch, IconWarning } from "./icons";
import { SeverityTag, VerdictMark } from "./marks";
import { Button, Callout, EmptyState, Panel } from "./primitives";


type EtapeLive = {
  n: number;
  action?: string;
  tool?: string;
  params?: Record<string, unknown>;
  thought?: string;
  observation?: string;
  open_questions?: string[];
  truncated?: boolean;
  at?: string;
};

type Arrivee = {
  at?: string;
  newAlerts: number;
  newCases: number;
  caseIds: number[];
  error?: string;
};

type CasLive = {
  caseId: number;
  ruleName?: string;
  severity?: string;
  occurrences?: number;
  startedAt?: string;
  steps: EtapeLive[];
  verdict?: string;
  confidence?: number;
  tokens?: number;
  securityOverride?: boolean;
  injection?: boolean;
};

export function LiveAgent() {
  const [connecte, setConnecte] = React.useState(false);
  const [arrivees, setArrivees] = React.useState<Arrivee[]>([]);
  const [statut, setStatut] = React.useState<RunStatus | null>(null);
  const [cas, setCas] = React.useState<CasLive[]>([]);
  const [runId, setRunId] = React.useState<string | null>(null);
  const [arretEnCours, setArretEnCours] = React.useState(false);

  React.useEffect(() => {
    const controleur = new AbortController();
    getRunStatus(controleur.signal)
      .then((r) => !controleur.signal.aborted && setStatut(r))
      .catch(() => {
      });
    return () => controleur.abort();
  }, []);

  React.useEffect(() => {
    let annule = false;
    (async () => {
      try {
        const s = await getRunStatus();
        if (annule || !s.running || !s.run?.current_case_id) return;
        const id = s.run.current_case_id;
        setRunId(s.run.run_id);
        setCas((actuels) =>
          actuels.some((c) => c.caseId === id)
            ? actuels
            : [{ caseId: id, steps: [] } as CasLive, ...actuels],
        );
      } catch {
      }
    })();
    return () => {
      annule = true;
    };
  }, []);

  const sansIdentite = cas.filter((c) => !c.ruleName).map((c) => c.caseId).join(",");
  React.useEffect(() => {
    if (!sansIdentite) return;
    let annule = false;
    (async () => {
      try {
        const lignes = await listCases();
        if (annule) return;
        const parId = new Map(lignes.map((l) => [l.id, l]));
        setCas((actuels) =>
          actuels.map((c) => {
            if (c.ruleName) return c;
            const ligne = parId.get(c.caseId);
            return ligne
              ? {
                  ...c,
                  ruleName: ligne.rule_name,
                  severity: ligne.severity,
                  occurrences: ligne.occurrence_count,
                }
              : c;
          }),
        );
      } catch {
      }
    })();
    return () => {
      annule = true;
    };
  }, [sansIdentite]);

  React.useEffect(() => {
    const source = openStream((evenement: StreamEvent) => {
      setConnecte(true);
      appliquer(evenement);
    });

    source.onerror = () => setConnecte(false);
    source.onopen = () => setConnecte(true);

    function appliquer(e: StreamEvent) {
      switch (e.type) {
        case "hello":
          if (e.run && typeof e.run === "object") {
            setRunId((e.run as { run_id?: string }).run_id ?? null);
          }
          break;

        case "run_started":
          setRunId(String(e.run_id ?? ""));
          setCas([]);
          break;

        case "case_started":
          setCas((actuels) => [
            {
              caseId: Number(e.case_id),
              ruleName: typeof e.rule_name === "string" ? e.rule_name : undefined,
              severity: typeof e.severity === "string" ? e.severity : undefined,
              occurrences: typeof e.occurrence_count === "number" ? e.occurrence_count : undefined,
              startedAt: typeof e.at === "string" ? e.at : undefined,
              steps: [],
            },
            ...actuels.filter((c) => c.caseId !== Number(e.case_id)),
          ]);
          break;

        case "step":
          setCas((actuels) => {
            const id = Number(e.case_id);
            const connu = actuels.some((c) => c.caseId === id);
            const liste = connu
              ? actuels
              : [{ caseId: id, steps: [] } as CasLive, ...actuels];

            return liste.map((c) =>
              c.caseId !== id
                ? c
                : {
                    ...c,
                    steps: [
                      ...c.steps.filter((s) => s.n !== Number(e.n)),
                      {
                        n: Number(e.n),
                        action: typeof e.action === "string" ? e.action : undefined,
                        tool: typeof e.tool === "string" ? e.tool : undefined,
                        params: (e.params as Record<string, unknown>) ?? undefined,
                        thought: typeof e.thought === "string" ? e.thought : undefined,
                        observation: typeof e.observation === "string" ? e.observation : undefined,
                        open_questions: Array.isArray(e.open_questions)
                          ? (e.open_questions as string[])
                          : undefined,
                        truncated: Boolean(e.truncated),
                        at: typeof e.at === "string" ? e.at : undefined,
                      },
                    ].sort((a, b) => a.n - b.n),
                  },
            );
          });
          break;

        case "case_done":
          setCas((actuels) =>
            actuels.map((c) =>
              c.caseId !== Number(e.case_id)
                ? c
                : {
                    ...c,
                    verdict: typeof e.verdict === "string" ? e.verdict : undefined,
                    confidence: typeof e.confidence === "number" ? e.confidence : undefined,
                    tokens: typeof e.tokens === "number" ? e.tokens : undefined,
                    securityOverride: Boolean(e.security_override),
                    injection: Boolean(e.injection_detected),
                  },
            ),
          );
          break;

        case "collect_done":
          setArrivees((precedentes) =>
            [
              {
                at: typeof e.at === "string" ? e.at : undefined,
                newAlerts: Number(e.new_alerts ?? 0),
                newCases: Number(e.new_cases ?? 0),
                caseIds: Array.isArray(e.case_ids) ? (e.case_ids as number[]) : [],
                error: typeof e.error === "string" ? e.error : undefined,
              },
              ...precedentes,
            ].slice(0, 5),
          );
          break;

        default:
          break;
      }

      if (["run_started", "case_done", "run_finished", "run_failed", "collect_done"].includes(e.type)) {
        getRunStatus()
          .then(setStatut)
          .catch(() => {});
      }
    }

    return () => source.close();
  }, []);

  async function arreter() {
    setArretEnCours(true);
    try {
      await stopRun();
      setStatut(await getRunStatus());
    } catch (cause) {
      if (!(cause instanceof ApiError)) throw cause;
    } finally {
      setArretEnCours(false);
    }
  }

  const enCours = statut?.running ?? false;

  return (
    <div className="mx-auto max-w-[1120px] px-4 py-6">
      <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <h1 className="text-xl font-semibold tracking-tight">Activité de l&apos;agent</h1>
          <Temoin connecte={connecte} enCours={enCours} />
        </div>

        {enCours ? (
          <Button size="md" loading={arretEnCours} onClick={arreter}>
            Arrêter après ce cas
          </Button>
        ) : (
          <Link href="/" className="no-underline">
            <Button size="md" variant="solid">
              Lancer une analyse
            </Button>
          </Link>
        )}
      </div>

      {statut ? (
        <p className="mb-5 text-sm text-muted">
          File : <span className="tnum text-ink">{statut.queue.pending}</span> en attente ·{" "}
          <span className="tnum text-ink">{statut.queue.analyzing}</span> en cours ·{" "}
          <span className="tnum text-ink">{statut.queue.done}</span> analysés
          {runId ? <span className="mono text-faint"> · run {runId}</span> : null}
        </p>
      ) : null}

      {arrivees.length > 0 ? <Arrivees liste={arrivees} /> : null}

      {cas.length === 0 ? (
        <EmptyState
          title={enCours ? "L'agent démarre…" : "Aucune activité en cours"}
          message={
            enCours
              ? "Le premier appel au modèle est en cours. Les étapes apparaîtront ici au fil de l'eau."
              : "Cet écran suit l'agent pendant qu'il travaille. Lancez une analyse depuis le poste de triage, puis revenez ici — ou laissez cet onglet ouvert, il se remplira tout seul."
          }
        />
      ) : (
        <ol className="space-y-5">
          {cas.map((c) => (
            <li key={c.caseId}>
              <CasEnCours cas={c} actif={enCours && !c.verdict} />
            </li>
          ))}
        </ol>
      )}
    </div>
  );
}


function Arrivees({ liste }: { liste: Arrivee[] }) {
  return (
    <section aria-label="Alertes entrées" className="mb-5">
      <ol className="space-y-1.5">
        {liste.map((a, index) => (
          <li
            key={`${a.at ?? "sans-date"}-${index}`}
            className="flex items-start gap-2 text-sm"
          >
            <span className="mt-0.5 shrink-0 text-muted">
              {a.error ? <IconWarning size={14} /> : <IconFlag size={14} />}
            </span>
            <span className="measure text-muted">
              {a.at ? (
                <span className="tnum text-faint">{formatDateTime(a.at)} · </span>
              ) : null}
              {a.error ? (
                <>Collecte en échec : {a.error}</>
              ) : a.newAlerts === 0 ? (
                <span className="text-faint">
                  Vérification du SIEM — rien de nouveau.
                </span>
              ) : (
                <>
                  <span className="tnum text-ink">{a.newAlerts}</span>{" "}
                  {a.newAlerts > 1 ? "alertes entrées" : "alerte entrée"} depuis le SIEM
                  {a.newCases > 0 ? (
                    <>
                      {" — "}
                      <span className="text-ink">
                        {a.newCases} {a.newCases > 1 ? "nouveaux cas" : "nouveau cas"}
                      </span>
                      {a.caseIds.length > 0 ? (
                        <span className="text-faint tnum">
                          {" "}
                          (n° {a.caseIds.join(", ")})
                        </span>
                      ) : null}
                    </>
                  ) : (
                    <span className="text-faint">
                      {" "}
                      — toutes rattachées à des cas existants, aucun dossier ouvert
                    </span>
                  )}
                </>
              )}
            </span>
          </li>
        ))}
      </ol>
    </section>
  );
}


function Temoin({ connecte, enCours }: { connecte: boolean; enCours: boolean }) {
  const [libelle, couleur] = !connecte
    ? ["flux interrompu", "var(--sev-high)"]
    : enCours
      ? ["en direct", "var(--ok)"]
      : ["à l'écoute", "var(--muted)"];

  return (
    <span className="inline-flex items-center gap-1.5 text-xs" style={{ color: couleur }}>
      <span
        className={`inline-block h-2 w-2 rounded-full ${connecte && enCours ? "animate-breathe" : ""}`}
        style={{ background: couleur }}
        aria-hidden="true"
      />
      {libelle}
    </span>
  );
}

function CasEnCours({ cas, actif }: { cas: CasLive; actif: boolean }) {
  const meta = cas.verdict ? verdictMeta(cas.verdict) : null;

  return (
    <Panel className="overflow-hidden">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 border-b border-line px-4 py-2.5">
        <SeverityTag value={cas.severity} />
        <Link href={`/cases/${cas.caseId}`} className="mono text-sm text-faint no-underline">
          cas #{cas.caseId}
        </Link>
        <span className="min-w-0 flex-1 truncate font-medium text-ink">
          {cleanRuleName(cas.ruleName) || `Cas ${cas.caseId}`}
        </span>

        {meta ? (
          <span className="inline-flex items-center gap-1.5 text-sm">
            <VerdictMark value={meta.key} />
            <span style={{ color: meta.color }}>{meta.label}</span>
            <span className="text-faint tnum">{formatConfidence(cas.confidence)}</span>
          </span>
        ) : (
          <span className="inline-flex items-center gap-1.5 text-sm text-accent">
            <span className={actif ? "animate-breathe" : ""}>
              <IconSearch size={14} />
            </span>
            enquête en cours
          </span>
        )}
      </div>

      {cas.securityOverride || cas.injection ? (
        <div className="border-b border-line px-4 py-2.5">
          <Callout
            tone="high"
            icon={<IconWarning size={16} />}
            title={
              cas.injection
                ? "Tentative d'injection détectée dans les données de ce cas"
                : "Garde-fou déterministe déclenché sur ce cas"
            }
          >
            <p className="measure text-sm">
              {cas.injection
                ? "Le cas n'est pas mémorisé pour le RAG (anti-empoisonnement), et le signal renforce le soupçon de malveillance."
                : "Le verdict affiché a été imposé par une règle codée en dur, pas choisi par le modèle."}
            </p>
          </Callout>
        </div>
      ) : null}

      {cas.steps.length === 0 ? (
        <p className="px-4 py-4 text-sm text-muted">
          Premier appel au modèle en cours… la première étape apparaîtra dès que le
          modèle aura répondu, en général une dizaine de secondes.
        </p>
      ) : (
        <ol className="divide-y divide-line">
          {cas.steps.map((etape) => (
            <li key={etape.n} className="px-4 py-3 animate-fade">
              <EtapeVue etape={etape} />
            </li>
          ))}
        </ol>
      )}

      {cas.tokens ? (
        <p className="border-t border-line px-4 py-2 text-xs text-faint tnum">
          {cas.steps.filter((s) => s.action !== "parse_error").length} étape
          {cas.steps.filter((s) => s.action !== "parse_error").length > 1 ? "s" : ""}
          {cas.steps.some((s) => s.action === "parse_error")
            ? ` · ${cas.steps.filter((s) => s.action === "parse_error").length} tour(s) illisible(s)`
            : ""}{" "}
          · {cas.tokens} tokens
        </p>
      ) : null}
    </Panel>
  );
}

function EtapeVue({ etape }: { etape: EtapeLive }) {
  const conclusion = etape.action === "conclude";

  if (etape.action === "parse_error") {
    return (
      <div className="flex gap-3">
        <span className="mono flex h-6 w-6 shrink-0 items-center justify-center rounded-sm border border-dashed border-line text-sm text-faint tnum">
          {etape.n}
        </span>
        <div className="min-w-0 flex-1">
          <p className="flex flex-wrap items-center gap-2">
            <span className="text-high">
              <IconWarning size={14} />
            </span>
            <span className="font-medium text-muted">Tour illisible</span>
            <span className="text-xs text-faint">
              la sortie du modèle n&apos;était pas un JSON valide — nouvelle tentative
            </span>
          </p>
          {etape.observation ? (
            <p className="mono mt-1.5 measure break-words text-xs text-faint">
              {etape.observation}
            </p>
          ) : null}
        </div>
      </div>
    );
  }

  return (
    <div className="flex gap-3">
      <span
        className={[
          "mono flex h-6 w-6 shrink-0 items-center justify-center rounded-sm border text-sm tnum",
          conclusion ? "border-line-strong bg-raised text-ink" : "border-line text-muted",
        ].join(" ")}
      >
        {etape.n}
      </span>

      <div className="min-w-0 flex-1">
        <p className="flex flex-wrap items-center gap-2">
          <span className={conclusion ? "text-ink" : "text-muted"}>
            {conclusion ? <IconFlag size={14} /> : <IconSearch size={14} />}
          </span>
          <span className="font-medium text-ink">
            {conclusion ? "Conclusion" : toolLabel(etape.tool) || "Action"}
          </span>
          {etape.at ? (
            <span className="text-xs text-faint tnum">{formatDateTimePrecise(etape.at)}</span>
          ) : null}
        </p>

        {etape.thought ? (
          <p className="prose mt-1.5 text-ink">{etape.thought}</p>
        ) : null}

        {etape.params && Object.keys(etape.params).length > 0 ? (
          <p className="mono mt-1.5 text-sm text-faint break-all">
            {Object.entries(etape.params)
              .map(([k, v]) => `${k}=${typeof v === "object" ? JSON.stringify(v) : String(v)}`)
              .join("  ")}
          </p>
        ) : null}

        {etape.observation ? (
          <pre className="mono mt-2 max-h-40 overflow-auto rounded-sm border border-line bg-canvas px-2.5 py-2 text-sm text-ink whitespace-pre-wrap">
            {etape.observation}
          </pre>
        ) : null}

        {etape.open_questions?.length ? (
          <ul className="measure mt-2 space-y-0.5">
            {etape.open_questions.map((q, i) => (
              <li key={i} className="flex gap-2 text-sm text-muted">
                <span className="shrink-0 text-faint">—</span>
                <span>{q}</span>
              </li>
            ))}
          </ul>
        ) : null}

        {etape.truncated ? (
          <p className="mt-1.5 text-xs text-faint">
            Aperçu tronqué pour le direct — la trace complète est sur l&apos;écran du cas.
          </p>
        ) : null}
      </div>
    </div>
  );
}
