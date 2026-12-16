"use client";

import Link from "next/link";
import * as React from "react";

import { ApiError, CLIENT_ID, getCase, type CaseDetail as Payload } from "@/lib/api";
import {
  accessSummary,
  binaryName,
  classifyOverrides,
  cleanRuleName,
  extractEvidence,
  formatConfidence,
  formatCount,
  formatDateTimePrecise,
  latestHumanDecision,
  narrateTrace,
  readTrigger,
  securityOverrides,
  severity,
  sortEvidence,
  stopReasonLabel,
  toolLabel,
  verdict as verdictMeta,
} from "@/lib/domain";

import { IconArrowLeft } from "./icons";
import { SeverityGauge, VerdictMark } from "./marks";
import { Button, ErrorState, Skeleton } from "./primitives";

export function CaseReport({ id }: { id: string }) {
  const [data, setData] = React.useState<Payload | null>(null);
  const [erreur, setErreur] = React.useState<ApiError | null>(null);
  const [genereLe, setGenereLe] = React.useState<string | null>(null);

  React.useEffect(() => {
    const controleur = new AbortController();
    getCase(id, controleur.signal)
      .then((payload) => {
        if (controleur.signal.aborted) return;
        setData(payload);
        setGenereLe(new Date().toISOString());
      })
      .catch((cause) => {
        if (controleur.signal.aborted) return;
        setErreur(cause instanceof ApiError ? cause : new ApiError(0, null, String(cause)));
      });
    return () => controleur.abort();
  }, [id]);

  if (erreur) {
    return (
      <div className="mx-auto max-w-[840px] px-6 py-8">
        <ErrorState title={`Cas ${id} indisponible`} message={erreur.message} />
      </div>
    );
  }

  if (!data || !genereLe) {
    return (
      <div className="mx-auto max-w-[840px] space-y-4 px-6 py-8">
        <Skeleton className="h-8 w-72" />
        <Skeleton className="h-48 w-full" />
      </div>
    );
  }

  const { case: record, alerts, verdict, audit } = data;
  const meta = verdict ? verdictMeta(verdict.verdict) : null;
  const overrides = classifyOverrides(securityOverrides(audit), verdict?.created_at);
  const decision = latestHumanDecision(audit);
  const trace = narrateTrace(verdict?.steps);
  const preuves = sortEvidence(alerts.map(extractEvidence));
  const declencheur = readTrigger(alerts[0]);
  const hotes = Array.from(new Set(alerts.map((a) => a.entities?.host).filter(Boolean)));
  const comptes = Array.from(new Set(alerts.map((a) => a.entities?.user).filter(Boolean)));

  const reference = `CAS-${String(record.id).padStart(5, "0")}`;

  return (
    <>
      <BandeauImpression position="haut" reference={reference} genereLe={genereLe} />
      <BandeauImpression position="bas" reference={reference} genereLe={genereLe} />

      <article className="mx-auto max-w-[840px] px-6 py-8">
        <div className="print-hidden mb-8 flex flex-wrap items-center justify-between gap-3">
          <Link
            href={`/cases/${record.id}`}
            className="inline-flex items-center gap-1.5 text-sm text-muted no-underline hover:text-ink"
          >
            <IconArrowLeft size={15} />
            Retour au dossier
          </Link>
          <div className="flex items-center gap-3">
            <p className="text-xs text-faint">
              Dans la boîte d&apos;impression, choisir « Enregistrer au format PDF ».
            </p>
            <Button variant="solid" onClick={() => window.print()}>
              Télécharger le rapport
            </Button>
          </div>
        </div>

        <header className="print-keep">
          <div className="flex items-baseline justify-between gap-4 border-b-2 border-line-strong pb-2">
            <p className="cote">Rapport d&apos;enquête</p>
            <p className="cote">{reference}</p>
          </div>

          <h1 className="mt-4 text-xl font-semibold tracking-tight text-ink">
            {cleanRuleName(record.rule_name) || `Cas ${record.id}`}
          </h1>
          <p className="mt-1 text-sm text-muted">
            {`Dossier ouvert le ${formatDateTimePrecise(record.created_at ?? record.first_seen)}`}
            {decision ? " · tranché par un analyste" : " · en attente de contreseing"}
          </p>

          <dl className="mt-5 grid grid-cols-2 gap-x-8 gap-y-3 border-y border-line py-4 sm:grid-cols-3">
            <Meta label="Client" valeur={CLIENT_ID} mono />
            <Meta label="Gravité au déclenchement" valeur={severity(record.severity).label} />
            <Meta label={hotes.length > 1 ? "Hôtes" : "Hôte"} valeur={hotes.join(", ") || "—"} mono />
            <Meta
              label={comptes.length > 1 ? "Comptes" : "Compte"}
              valeur={comptes.join(", ") || "—"}
              mono
            />
            <Meta
              label="Occurrences"
              valeur={`${record.occurrence_count} regroupée${record.occurrence_count > 1 ? "s" : ""} · ${alerts.length} alerte${alerts.length > 1 ? "s" : ""}`}
            />
            {typeof declencheur.riskScore === "number" ? (
              <Meta label="Score de risque de la règle" valeur={`${declencheur.riskScore} / 100`} />
            ) : null}
            <Meta
              label="Fenêtre observée"
              valeur={`${formatDateTimePrecise(record.first_seen)} → ${formatDateTimePrecise(record.last_seen)}`}
            />
            <Meta label="Empreinte" valeur={record.fingerprint ?? "—"} mono />
          </dl>

          {verdict && meta ? (
            <div className="mt-5 grid grid-cols-1 gap-3 sm:grid-cols-3">
              <Cartouche titre="Verdict de l'agent">
                <span className="flex items-center gap-2">
                  <VerdictMark value={verdict.verdict} size={15} />
                  <span className="font-semibold" style={{ color: meta.color }}>
                    {meta.short}
                  </span>
                </span>
              </Cartouche>
              <Cartouche titre="Gravité évaluée">
                <span className="flex items-center gap-2">
                  <SeverityGauge value={verdict.severity} size={14} />
                  <span
                    className="font-semibold"
                    style={{ color: severity(verdict.severity).color }}
                  >
                    {severity(verdict.severity).label}
                  </span>
                </span>
              </Cartouche>
              <Cartouche titre="Confiance auto-déclarée">
                <span className="font-semibold tnum text-ink">
                  {formatConfidence(verdict.confidence)}
                </span>
                <span className="mt-0.5 block text-xs font-normal text-faint">
                  mal calibrée — indicateur secondaire
                </span>
              </Cartouche>
            </div>
          ) : null}
        </header>

        <div className="mt-8 space-y-8">
          <Bloc numero="1" titre="Ce qui a déclenché l'alerte">
            {declencheur.reason ? (
              <p className="prose text-ink">{declencheur.reason}</p>
            ) : (
              <p className="prose text-muted">
                La règle n&apos;a pas fourni de motif rédigé pour cette alerte.
              </p>
            )}
            {declencheur.ruleDescription ? (
              <p className="prose mt-3 text-muted">{declencheur.ruleDescription}</p>
            ) : null}
            {declencheur.mitreFromRule.length > 0 ? (
              <p className="mt-3 text-sm text-muted">
                {"Techniques visées par la règle : "}
                <span className="mono text-ink">{declencheur.mitreFromRule.join(", ")}</span>
              </p>
            ) : null}
          </Bloc>

          <Bloc numero="2" titre="Conclusion de l'agent">
            {verdict && meta ? (
              <>
                {overrides.current.length > 0 ? (
                  <div
                    className="print-keep mb-4 rounded-md border px-3.5 py-3"
                    style={{ borderColor: "var(--sev-high)", background: "var(--tint-high)" }}
                  >
                    <p className="font-semibold text-ink">
                      Garde-fou déterministe déclenché — verdict imposé, non choisi par le modèle
                    </p>
                    {overrides.current.map((o) => (
                      <p key={o.id} className="mt-1 text-sm text-muted">
                        {o.reason}
                      </p>
                    ))}
                  </div>
                ) : null}

                {verdict.rationale ? <p className="prose text-ink">{verdict.rationale}</p> : null}

                {verdict.mitre?.length ? (
                  <p className="mt-3 text-sm">
                    <span className="text-muted">{"Techniques MITRE ATT&CK retenues : "}</span>
                    <span className="mono text-ink">{verdict.mitre.join(", ")}</span>
                  </p>
                ) : null}

                {verdict.recommendations?.length ? (
                  <div className="mt-5">
                    <h3 className="cote">Actions recommandées</h3>
                    <ol className="mt-2 space-y-2">
                      {verdict.recommendations.map((r, i) => (
                        <li key={i} className="prose print-keep flex gap-3">
                          <span className="tnum shrink-0 text-faint">{i + 1}.</span>
                          <span className="text-ink">{r}</span>
                        </li>
                      ))}
                    </ol>
                  </div>
                ) : null}
              </>
            ) : (
              <p className="prose text-muted">
                Ce cas n&apos;a pas encore été instruit par l&apos;agent : il n&apos;y a pas de
                conclusion à rapporter.
              </p>
            )}
          </Bloc>

          {trace.length > 0 ? (
            <Bloc
              numero="3"
              titre="Déroulé de l'enquête"
              chapeau={`L'agent a mené ${trace.length} étape${trace.length > 1 ? "s" : ""} avant de conclure. Chaque étape indique pourquoi elle a été engagée, ce que l'outil a renvoyé, et ce qui restait ouvert ensuite.`}
            >
              <ol className="space-y-5">
                {trace.map((etape) => (
                  <li key={etape.n} className="print-keep">
                    {etape.gapBefore > 0 ? (
                      <p className="mb-2 text-sm" style={{ color: "var(--sev-high)" }}>
                        {etape.gapBefore > 1
                          ? `${etape.gapBefore} tours illisibles`
                          : "1 tour illisible"}
                        {" — sortie du modèle non analysable ; la numérotation conserve le trou."}
                      </p>
                    ) : null}

                    <EtapeRapport etape={etape} />
                  </li>
                ))}
              </ol>

              {verdict ? (
                <p className="mt-5 border-t border-line pt-3 text-sm text-muted">
                  {`Arrêt de l'enquête : ${stopReasonLabel(verdict.stopped_reason)}. `}
                  {`${formatCount(verdict.total_tokens)} tokens consommés, modèle `}
                  <span className="mono text-ink">{verdict.model ?? "non renseigné"}</span>.
                </p>
              ) : null}
            </Bloc>
          ) : null}

          <Bloc numero="4" titre="Pièces au dossier">
            {preuves.length === 0 ? (
              <p className="prose text-muted">Aucune alerte exploitable rattachée à ce cas.</p>
            ) : (
              <ol className="divide-y divide-line">
                {preuves.map((p, i) => (
                  <li key={p.sourceId} className="print-keep py-3 first:pt-0">
                    <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
                      <span className="cote">Pièce {i + 1}</span>
                      <span className="text-xs text-faint tnum">
                        {formatDateTimePrecise(p.timestamp)}
                      </span>
                    </div>
                    <div className="mt-1.5">
                      {p.kind === "process-access" ? (
                        <>
                          <p className="flex flex-wrap items-baseline gap-2">
                            <code className="mono text-ink">{binaryName(p.sourceImage)}</code>
                            <span aria-hidden="true" className="text-faint">
                              →
                            </span>
                            <code className="mono text-ink">{binaryName(p.targetImage)}</code>
                            <code className="mono text-sm text-muted">{p.mask?.raw ?? "—"}</code>
                          </p>
                          <p
                            className="mt-1 text-sm"
                            style={{
                              color: p.mask?.isMemoryRead ? "var(--sev-critical)" : "var(--muted)",
                            }}
                          >
                            {p.mask?.isMemoryRead ? (
                              <strong>
                                Lecture de la mémoire du processus cible — signature technique
                                d&apos;un vol de credentials.
                              </strong>
                            ) : (
                              accessSummary(p.mask)
                            )}
                          </p>
                          {p.mask?.rights.length ? (
                            <p className="mono mt-1 text-micro text-faint">
                              {p.mask.rights.join(" · ")}
                            </p>
                          ) : null}
                        </>
                      ) : p.kind === "process-create" ? (
                        <>
                          <p className="flex flex-wrap items-baseline gap-2">
                            <code className="mono text-ink">{binaryName(p.parentImage)}</code>
                            <span aria-hidden="true" className="text-faint">
                              →
                            </span>
                            <code className="mono text-ink">{binaryName(p.image)}</code>
                            {p.accountUser ? (
                              <span className="text-sm text-muted">{p.accountUser}</span>
                            ) : null}
                          </p>
                          {p.commandLine ? (
                            <pre className="print-expand mono mt-1.5 max-h-56 overflow-auto rounded-sm border border-line bg-raised px-2.5 py-2 text-sm text-ink whitespace-pre-wrap break-all">
                              {p.commandLine}
                            </pre>
                          ) : null}
                        </>
                      ) : (
                        <p className="text-sm text-muted">
                          {"Événement "}
                          <span className="mono">{p.eventCode}</span>
                          {" — champs non modélisés par l'interface."}
                        </p>
                      )}
                    </div>
                  </li>
                ))}
              </ol>
            )}

            <p className="mt-4 text-xs text-faint">
              {"Les pièces sont classées par droits obtenus, jamais par valeur du masque. "}
              <span className="mono">GrantedAccess</span>
              {" est un masque de bits : "}
              <span className="mono">0x1010</span>
              {" contient "}
              <span className="mono">PROCESS_VM_READ</span>
              {" alors que "}
              <span className="mono">0x2000</span>
              {", numériquement supérieur, ne l'a pas."}
            </p>
          </Bloc>

          <Bloc numero="5" titre="Décision de l'analyste">
            {decision ? (
              <div
                className="print-keep rounded-md border px-4 py-3.5"
                style={{ borderColor: "var(--border-strong)", background: "var(--surface-2)" }}
              >
                <p className="prose text-ink">
                  {decision.humanVerdict
                    ? `Verdict retenu : ${verdictMeta(decision.humanVerdict).label}.`
                    : "Verdict de l'agent validé."}
                  {verdict &&
                  decision.humanVerdict &&
                  verdictMeta(decision.humanVerdict).key !== verdictMeta(verdict.verdict).key
                    ? " Il s'agit d'une correction du verdict de l'agent."
                    : ""}
                </p>
                {decision.comment ? (
                  <p className="prose mt-2 text-muted">« {decision.comment} »</p>
                ) : null}
                <p className="cote mt-3">
                  Contresigné le {formatDateTimePrecise(decision.createdAt)}
                </p>
              </div>
            ) : (
              <p className="prose text-muted">
                Ce dossier n&apos;a pas encore été contresigné. Le verdict ci-dessus est une
                proposition de l&apos;agent, pas une décision.
              </p>
            )}
          </Bloc>

          <Bloc numero="A" titre="Annexe — traçabilité">
            <dl className="grid grid-cols-1 gap-x-8 gap-y-2.5 text-sm sm:grid-cols-2">
              <Meta label="Modèle ayant produit le verdict" valeur={verdict?.model ?? "—"} mono />
              <Meta
                label="Version et empreinte du prompt"
                valeur={
                  audit[0]?.prompt_version
                    ? `${audit[0].prompt_version} · ${audit[0].prompt_hash?.slice(0, 8) ?? "—"}`
                    : "—"
                }
                mono
              />
              <Meta label="Empreinte de déduplication" valeur={record.fingerprint ?? "—"} mono />
              <Meta
                label="Événements au journal d'audit"
                valeur={`${audit.length} · append-only`}
              />
            </dl>

            <p className="prose mt-4 text-muted">
              Ce rapport reproduit une enquête automatisée et la décision humaine qui l&apos;a
              close. L&apos;agent instruit et propose ; la responsabilité de la décision appartient
              à l&apos;analyste signataire.
            </p>
          </Bloc>
        </div>
      </article>
    </>
  );
}


function EtapeRapport({ etape }: { etape: ReturnType<typeof narrateTrace>[number] }) {
  return (
    <div>
      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1 border-b border-line pb-1.5">
        <span className="cote">Étape {etape.n}</span>
        <span className="font-semibold text-ink">
          {etape.isConclusion ? "Conclusion" : toolLabel(etape.tool) || "Action"}
        </span>
        {!etape.isConclusion && etape.tool ? (
          <code className="mono text-sm text-muted break-all">
            {etape.tool}
            {etape.params && Object.keys(etape.params).length > 0
              ? `(${Object.entries(etape.params)
                  .map(([k, v]) => `${k}=${typeof v === "object" ? JSON.stringify(v) : String(v)}`)
                  .join(", ")})`
              : ""}
          </code>
        ) : null}
      </div>

      <div className="mt-2.5 grid grid-cols-1 gap-x-6 gap-y-3 md:grid-cols-3">
        <Colonne titre="Pourquoi cette étape">
          <p className="text-ink">{etape.thought || "—"}</p>
          {etape.motivatedBy.length > 0 ? (
            <p className="mt-1.5 text-muted">
              {`Engagée pour lever ce que l'étape ${etape.previousN} laissait ouvert : `}
              {etape.motivatedBy.join(" / ")}
            </p>
          ) : null}
        </Colonne>

        <Colonne titre={etape.isConclusion ? "Ce que l'agent retient" : "Ce que l'outil a renvoyé"}>
          {etape.observation ? (
            <pre className="print-expand mono whitespace-pre-wrap break-words text-sm text-ink">
              {etape.observation}
            </pre>
          ) : (
            <p className="text-muted">
              {etape.isConclusion
                ? "L'agent conclut sans nouvel appel d'outil."
                : "Aucun retour."}
            </p>
          )}
        </Colonne>

        <Colonne titre="Ce qui reste ouvert">
          {etape.open_questions?.length ? (
            <ul className="space-y-1">
              {etape.open_questions.map((q, i) => (
                <li key={i} className="flex gap-1.5 text-muted">
                  <span className="shrink-0 text-faint">—</span>
                  <span>{q}</span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-muted">
              Plus de question déterminante : c&apos;est le critère de convergence de l&apos;agent.
            </p>
          )}
        </Colonne>
      </div>
    </div>
  );
}

function Colonne({ titre, children }: { titre: string; children: React.ReactNode }) {
  return (
    <div className="min-w-0">
      <h4 className="cote">{titre}</h4>
      <div className="mt-1 text-sm">{children}</div>
    </div>
  );
}


function Bloc({
  numero,
  titre,
  chapeau,
  children,
}: {
  numero: string;
  titre: string;
  chapeau?: string;
  children: React.ReactNode;
}) {
  return (
    <section className="md:grid md:grid-cols-[var(--gutter)_minmax(0,1fr)] md:gap-x-6">
      <div className="mb-1.5 md:mb-0 md:pt-1 md:text-right">
        <span className="cote">{numero}</span>
      </div>
      <div className="min-w-0">
        <h2 className="border-b border-line pb-1.5 text-lg font-semibold tracking-tight text-ink">
          {titre}
        </h2>
        {chapeau ? <p className="prose mt-2.5 text-muted">{chapeau}</p> : null}
        <div className="pt-3">{children}</div>
      </div>
    </section>
  );
}

function Meta({ label, valeur, mono }: { label: string; valeur: React.ReactNode; mono?: boolean }) {
  return (
    <div className="min-w-0">
      <dt className="text-xs text-muted">{label}</dt>
      <dd className={`mt-0.5 text-ink ${mono ? "mono break-all" : ""}`}>{valeur}</dd>
    </div>
  );
}

function Cartouche({ titre, children }: { titre: string; children: React.ReactNode }) {
  return (
    <div className="print-keep rounded-md border border-line bg-surface px-3.5 py-3">
      <p className="cote">{titre}</p>
      <p className="mt-1.5 text-base">{children}</p>
    </div>
  );
}

function BandeauImpression({
  position,
  reference,
  genereLe,
}: {
  position: "haut" | "bas";
  reference: string;
  genereLe: string;
}) {
  const enHaut = position === "haut";
  return (
    <div
      aria-hidden="true"
      className={[
        "hidden print:fixed print:left-0 print:right-0 print:block",
        enHaut ? "print:top-0" : "print:bottom-0",
      ].join(" ")}
      style={{ fontSize: "7.5pt", color: "var(--faint)" }}
    >
      <div
        className={[
          "flex items-baseline justify-between px-[16mm]",
          enHaut ? "border-b pb-1" : "border-t pt-1",
        ].join(" ")}
        style={{ borderColor: "var(--border)" }}
      >
        {enHaut ? (
          <>
            <span style={{ letterSpacing: "0.08em", textTransform: "uppercase" }}>
              AI Alert Triage · rapport d&apos;enquête
            </span>
            <span>{reference}</span>
          </>
        ) : (
          <>
            <span>Confidentiel · instruit par agent IA, contreseing humain requis</span>
            <span>{formatDateTimePrecise(genereLe)}</span>
          </>
        )}
      </div>
    </div>
  );
}
