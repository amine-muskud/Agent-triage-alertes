"use client";

import Link from "next/link";
import * as React from "react";

import {
  ApiError,
  getCase,
  reanalyzeCase,
  type CaseDetail as CaseDetailPayload,
} from "@/lib/api";
import {
  caseStatus,
  classifyOverrides,
  cleanRuleName,
  formatDateTimePrecise,
  latestHumanDecision,
  readTrigger,
  securityOverrides,
  verdict as verdictMeta,
} from "@/lib/domain";

import { AgentChat } from "./agent-chat";
import { AuditLog } from "./audit-log";
import { DecisionBar } from "./decision-bar";
import { Evidence } from "./evidence";
import { IconArrowLeft, IconClock, IconRefresh, IconShield } from "./icons";
import { InvestigationTrace } from "./investigation-trace";
import { ModelPicker } from "./model-picker";
import { SeverityTag } from "./marks";
import { DocketHead } from "./docket";
import { Button, Callout, ErrorState, Section, Skeleton } from "./primitives";
import { VerdictPanel } from "./verdict-panel";

export function CaseDetail({ id }: { id: string }) {
  const [data, setData] = React.useState<CaseDetailPayload | null>(null);
  const [error, setError] = React.useState<ApiError | null>(null);
  const [reloadKey, setReloadKey] = React.useState(0);
  const [relance, setRelance] = React.useState<"envoi" | "lancee" | null>(null);
  const [relanceErreur, setRelanceErreur] = React.useState<string | null>(null);
  const [modele, setModele] = React.useState<string | null>(null);
  const [choixModele, setChoixModele] = React.useState(false);

  React.useEffect(() => {
    const controller = new AbortController();

    getCase(id, controller.signal)
      .then((payload) => {
        if (controller.signal.aborted) return;
        setData(payload);
        setError(null);
      })
      .catch((cause) => {
        if (controller.signal.aborted) return;
        if (cause instanceof DOMException && cause.name === "AbortError") return;
        setError(cause instanceof ApiError ? cause : new ApiError(0, null, String(cause)));
      });

    return () => controller.abort();
  }, [id, reloadKey]);

  if (error) {
    return (
      <Frame>
        <ErrorState
          title={error.isNotFound ? `Cas ${id} introuvable` : "Impossible de charger ce cas"}
          message={error.message}
          hint={
            error.isOffline
              ? "Démarrer le backend : docker compose up -d, puis uvicorn app.main:app --reload --port 8000"
              : undefined
          }
          onRetry={error.isNotFound ? undefined : () => setReloadKey((key) => key + 1)}
        />
      </Frame>
    );
  }

  if (!data) {
    return (
      <Frame>
        <DetailSkeleton />
      </Frame>
    );
  }

  const { case: record, alerts, verdict, audit } = data;
  const status = caseStatus(record.status);
  const overrides = classifyOverrides(securityOverrides(audit), verdict?.created_at);
  const decision = latestHumanDecision(audit);

  const hosts = distinct(alerts.map((alert) => alert.entities?.host));
  const users = distinct(alerts.map((alert) => alert.entities?.user));

  async function relancerEnquete() {
    setRelance("envoi");
    setRelanceErreur(null);
    try {
      await reanalyzeCase(id, modele);
      setRelance("lancee");
    } catch (cause) {
      setRelance(null);
      setRelanceErreur(cause instanceof ApiError ? cause.message : String(cause));
    }
  }

  return (
    <>
      <Frame>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <Link
            href="/file"
            className="inline-flex items-center gap-1.5 text-sm text-muted no-underline hover:text-ink"
          >
            <IconArrowLeft size={15} />
            File de triage
          </Link>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              size="sm"
              variant="quiet"
              loading={relance === "envoi"}
              disabled={relance === "lancee"}
              onClick={relancerEnquete}
              icon={<IconRefresh size={14} />}
              title="Refait produire un verdict par l'agent sur ce cas seulement. Le verdict actuel est conservé au journal d'audit."
            >
              {relance === "lancee" ? "Enquête relancée" : "Relancer l'enquête"}
            </Button>
            <Button
              size="sm"
              variant="quiet"
              onClick={() => setChoixModele((v) => !v)}
              aria-expanded={choixModele}
              disabled={relance === "lancee"}
            >
              {choixModele ? "Masquer le modèle" : "Choisir le modèle"}
            </Button>
            <Link href={`/cases/${record.id}/rapport`} className="no-underline">
              <Button size="sm">Rapport d&apos;enquête</Button>
            </Link>
          </div>
        </div>

        {choixModele && relance !== "lancee" ? (
          <div className="mt-3">
            <ModelPicker
              id="modele-relance"
              value={modele}
              onChange={setModele}
              disabled={relance === "envoi"}
            />
          </div>
        ) : null}

        {relanceErreur ? (
          <div className="mt-3">
            <Callout tone="high" title="La relance n'a pas pu être lancée" role="alert">
              <p className="measure">{relanceErreur}</p>
            </Callout>
          </div>
        ) : null}

        {relance === "lancee" ? (
          <div className="mt-3">
            <Callout tone="neutral" title="L'agent reprend ce dossier">
              <p className="measure">
                Le verdict actuel reste affiché jusqu&apos;à ce que le nouveau soit écrit —
                l&apos;ancien ne sera pas effacé, le journal d&apos;audit conservera les deux.{" "}
                <Link href="/live" className="text-accent">
                  Suivre le raisonnement en direct
                </Link>
                , puis rechargez cette page.
              </p>
            </Callout>
          </div>
        ) : null}

        <div className="mt-5">
          <DocketHead
            cote={`Cas ${record.id}`}
            titre={cleanRuleName(record.rule_name) || `Cas ${record.id}`}
            gravite={<SeverityTag value={record.severity} size="md" />}
            statut={
              <span className={`text-sm ${status.pending ? "text-accent" : "text-muted"}`}>
                {status.pending ? "En attente d'analyse" : "Instruit par l'agent"}
              </span>
            }
            classification={
              decision
                ? "Dossier tranché par un analyste"
                : "Instruction automatisée — contreseing humain requis"
            }
            faits={[
              { label: hosts.length > 1 ? "Hôtes" : "Hôte", valeur: hosts.length ? hosts.join(", ") : "—", mono: true },
              { label: users.length > 1 ? "Comptes" : "Compte", valeur: users.length ? users.join(", ") : "—", mono: true },
              {
                label: "Occurrences agrégées",
                valeur: (
                  <>
                    <span className="tnum">{record.occurrence_count}</span>
                    {alerts.length > 1 ? (
                      <a href="#preuve" className="text-muted">
                        {` · voir les ${alerts.length} alertes une par une`}
                      </a>
                    ) : (
                      <span className="text-muted">{` · 1 alerte rattachée`}</span>
                    )}
                  </>
                ),
              },
              { label: "Première apparition", valeur: <span className="tnum">{formatDateTimePrecise(record.first_seen)}</span> },
              { label: "Dernière apparition", valeur: <span className="tnum">{formatDateTimePrecise(record.last_seen)}</span> },
              { label: "Empreinte de déduplication", valeur: record.fingerprint ? record.fingerprint.slice(0, 16) : "—", mono: true },
            ]}
          />
        </div>

        <div className="mt-8 space-y-9">
          <Section id="declencheur" numero="1." title="Ce qui a déclenché l'alerte">
            <Declencheur alerts={alerts} />
          </Section>

          <Section id="verdict" numero="2." title="Conclusion de l'agent">
            {verdict ? (
              <div className="space-y-5">
                <VerdictPanel verdict={verdict} record={record} />

                {overrides.current.map((override) => (
                  <Callout
                    key={override.id}
                    tone="high"
                    role="alert"
                    icon={<IconShield size={18} />}
                    title="Garde-fou déterministe déclenché — ce verdict a été imposé, pas choisi par le modèle"
                  >
                    <p className="measure">{override.reason}</p>
                    {override.finalVerdict ? (
                      <p className="mt-1.5 text-ink">
                        Verdict imposé : {verdictMeta(override.finalVerdict).label}
                      </p>
                    ) : null}
                    <p className="mt-1.5 text-xs text-faint">
                      Règle codée en dur, hors de portée du modèle. C&apos;est la démonstration que
                      l&apos;agent ne décide pas seul.
                    </p>
                  </Callout>
                ))}
              </div>
            ) : (
              <Callout
                tone="neutral"
                icon={<IconClock size={18} />}
                title="Ce cas n'a pas encore été analysé"
              >
                <p className="measure">
                  Le worker ne l&apos;a pas encore pioché dans la file, ou son analyse n&apos;a pas
                  abouti. La preuve brute ci-dessous est déjà consultable — elle ne dépend pas de
                  l&apos;agent.
                </p>
              </Callout>
            )}
          </Section>

          {verdict ? (
            <Section
              id="enquete"
              numero="3."
              title="Déroulé de l'enquête"
              aside={
                verdict.steps?.length
                  ? `${verdict.steps.length} étape${verdict.steps.length > 1 ? "s" : ""} conservée${verdict.steps.length > 1 ? "s" : ""}`
                  : undefined
              }
            >
              <InvestigationTrace steps={verdict.steps} />
            </Section>
          ) : null}

          <Section
            id="preuve"
            numero="4."
            title="Pièces au dossier"
            aside={`${alerts.length} alerte${alerts.length > 1 ? "s" : ""}`}
          >
            <Evidence alerts={alerts} />
          </Section>

          <Section
            id="audit"
            numero="5."
            title="Journal d'audit"
            aside={`${audit.length} événement${audit.length > 1 ? "s" : ""}`}
          >
            <div className="space-y-4">
              {overrides.historical.length > 0 ? (
                <Callout
                  tone="neutral"
                  icon={<IconShield size={18} />}
                  title={
                    overrides.historical.length > 1
                      ? `${overrides.historical.length} garde-fous déclenchés lors d'analyses antérieures`
                      : "Un garde-fou s'est déclenché lors d'une analyse antérieure"
                  }
                >
                  <p className="measure">
                    Ce cas a été réanalysé depuis. Le verdict affiché plus haut ne découle pas de
                    ces déclenchements — ils portaient sur des verdicts précédents, conservés
                    ci-dessous.
                  </p>
                </Callout>
              ) : null}

              <AuditLog entries={audit} />
            </div>
          </Section>
          <AgentChat caseId={record.id} hasVerdict={verdict !== null} />
        </div>
      </Frame>

      <DecisionBar
        caseId={record.id}
        aiVerdict={verdict?.verdict ?? null}
        existing={decision}
        onRecorded={() => setReloadKey((key) => key + 1)}
      />
    </>
  );
}


function Declencheur({ alerts }: { alerts: CaseDetailPayload["alerts"] }) {
  const t = readTrigger(alerts[0]);

  if (!t.reason && !t.ruleDescription && t.riskScore === undefined) {
    return (
      <p className="measure text-muted">
        La règle n&apos;a pas fourni de motif rédigé pour cette alerte. Seuls les événements bruts,
        plus bas, disent ce qui s&apos;est passé.
      </p>
    );
  }

  return (
    <div className="space-y-3">
      {t.reason ? <p className="prose text-ink">{t.reason}</p> : null}
      {t.ruleDescription ? (
        <div>
          <h3 className="text-xs text-muted">Ce que cette règle cherche à détecter</h3>
          <p className="prose mt-1 text-muted">{t.ruleDescription}</p>
        </div>
      ) : null}

      <dl className="flex flex-wrap gap-x-8 gap-y-2 text-sm">
        {typeof t.riskScore === "number" ? (
          <span className="flex gap-1.5">
            <dt className="text-muted">Score de risque de la règle</dt>
            <dd className="tnum text-ink">{t.riskScore} / 100</dd>
          </span>
        ) : null}
        {t.mitreFromRule.length > 0 ? (
          <span className="flex gap-1.5">
            <dt className="text-muted">Techniques visées par la règle</dt>
            <dd className="mono text-ink">{t.mitreFromRule.join(", ")}</dd>
          </span>
        ) : null}
      </dl>
    </div>
  );
}

function Frame({ children }: { children: React.ReactNode }) {
  return <div className="mx-auto max-w-[1120px] px-4 py-6">{children}</div>;
}

const distinct = (values: (string | undefined)[]): string[] =>
  Array.from(new Set(values.filter((value): value is string => Boolean(value))));

function DetailSkeleton() {
  return (
    <div>
      <Skeleton className="h-3.5 w-28" />
      <Skeleton className="mt-5 h-3.5 w-40" />
      <Skeleton className="mt-3 h-6 w-2/3 max-w-lg" />
      <div className="mt-6 grid grid-cols-2 gap-4 border-t border-line pt-5 sm:grid-cols-3">
        {Array.from({ length: 6 }).map((_, index) => (
          <div key={index}>
            <Skeleton className="h-2.5 w-20" />
            <Skeleton className="mt-1.5 h-3.5 w-32" />
          </div>
        ))}
      </div>
      <div className="mt-9 space-y-3">
        <Skeleton className="h-4 w-40" />
        <Skeleton className="h-24 w-full" />
      </div>
      <p className="sr-only" role="status">
        Chargement du cas.
      </p>
    </div>
  );
}
