"use client";

import type { CaseRecord, Verdict } from "@/lib/api";
import {
  formatConfidence,
  formatCount,
  formatDateTimePrecise,
  severity,
  stopReasonLabel,
  verdict as verdictMeta,
} from "@/lib/domain";

import { SeverityTag, VerdictMark } from "./marks";
import { Fact, FactList } from "./primitives";

export function VerdictPanel({
  verdict,
  record,
}: {
  verdict: Verdict;
  record: CaseRecord;
}) {
  const meta = verdictMeta(verdict.verdict);
  const reassessed =
    severity(verdict.severity).key !== severity(record.severity).key &&
    severity(verdict.severity).level > 0;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-x-8 gap-y-4">
        <div>
          <p className="flex items-center gap-2.5">
            <VerdictMark value={verdict.verdict} size={18} />
            <span className="text-xl font-semibold tracking-tight" style={{ color: meta.color }}>
              {meta.label}
            </span>
          </p>
          <p className="mt-1.5 text-sm text-muted">{meta.gloss}</p>
        </div>

        <FactList columns={2}>
          <Fact label="Confiance auto-déclarée">
            <span className="tnum">{formatConfidence(verdict.confidence)}</span>
            <span className="mt-0.5 block text-xs text-faint">
              auto-évaluation du modèle, mal calibrée — indicateur secondaire
            </span>
          </Fact>

          <Fact label="Gravité évaluée par l'agent">
            <SeverityTag value={verdict.severity} size="md" />
            {reassessed ? (
              <span className="mt-1 block text-xs text-high">
                Réévaluée : la règle avait déclenché en {severity(record.severity).label}.
              </span>
            ) : null}
          </Fact>
        </FactList>
      </div>

      {verdict.rationale ? (
        <div>
          <h3 className="text-xs text-muted">Justification</h3>
          <p className="prose mt-1 text-ink">{verdict.rationale}</p>
        </div>
      ) : null}

      {verdict.mitre?.length ? (
        <div>
          <h3 className="text-xs text-muted">Techniques MITRE ATT&amp;CK</h3>
          <ul className="mt-1.5 flex flex-wrap gap-1.5">
            {verdict.mitre.map((technique) => (
              <li
                key={technique}
                className="mono rounded-sm border border-line bg-raised px-1.5 py-0.5 text-sm text-ink"
              >
                {technique}
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {verdict.recommendations?.length ? (
        <div>
          <h3 className="text-xs text-muted">Recommandations de l&apos;agent</h3>
          <ol className="mt-1.5 max-w-[66ch] space-y-2">
            {verdict.recommendations.map((recommendation, index) => (
              <li key={index} className="prose flex gap-2.5">
                <span className="tnum mt-px shrink-0 text-faint">{index + 1}.</span>
                <span className="text-ink">{recommendation}</span>
              </li>
            ))}
          </ol>
        </div>
      ) : null}

      <dl className="flex flex-wrap gap-x-6 gap-y-1 border-t border-line pt-3 text-xs text-muted">
        <span className="flex gap-1.5">
          <dt>Modèle</dt>
          <dd className="mono text-ink">{verdict.model ?? "non renseigné"}</dd>
        </span>
        <span className="flex gap-1.5">
          <dt>Arrêt</dt>
          <dd className="text-ink">{stopReasonLabel(verdict.stopped_reason) || "—"}</dd>
        </span>
        <span className="flex gap-1.5">
          <dt>Tokens</dt>
          <dd className="tnum text-ink">{formatCount(verdict.total_tokens)}</dd>
        </span>
        <span className="flex gap-1.5">
          <dt>Produit le</dt>
          <dd className="tnum text-ink">{formatDateTimePrecise(verdict.created_at)}</dd>
        </span>
      </dl>
    </div>
  );
}
