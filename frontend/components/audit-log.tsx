"use client";

import type { AuditEntry } from "@/lib/api";
import {
  auditActorLabel,
  auditEventLabel,
  formatDateTimePrecise,
  parseDate,
  verdict as verdictMeta,
} from "@/lib/domain";

import { EmptyState } from "./primitives";

export function AuditLog({ entries }: { entries: AuditEntry[] }) {
  if (!entries?.length) {
    return (
      <EmptyState
        title="Journal vide"
        message="Aucun événement d'audit pour ce cas. Il n'a encore été ni analysé, ni tranché."
      />
    );
  }

  const ordered = [...entries].sort(
    (a, b) => (parseDate(b.created_at)?.getTime() ?? 0) - (parseDate(a.created_at)?.getTime() ?? 0),
  );

  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[760px] border-collapse text-left">
        <thead>
          <tr className="border-b border-line text-xs text-muted">
            <th scope="col" className="py-2 pr-3 font-medium">Horodatage</th>
            <th scope="col" className="px-3 py-2 font-medium">Événement</th>
            <th scope="col" className="px-3 py-2 font-medium">Auteur</th>
            <th scope="col" className="px-3 py-2 font-medium">Modèle</th>
            <th scope="col" className="px-3 py-2 font-medium">Prompt</th>
            <th scope="col" className="py-2 pl-3 font-medium">Détail</th>
          </tr>
        </thead>
        <tbody>
          {ordered.map((entry) => (
            <tr key={entry.id} className="border-b border-line align-top">
              <td className="py-2 pr-3 text-sm text-muted tnum whitespace-nowrap">
                {formatDateTimePrecise(entry.created_at)}
              </td>
              <td className="px-3 py-2">
                <span className={entry.event_type === "security_override" ? "text-high" : "text-ink"}>
                  {auditEventLabel(entry.event_type)}
                </span>
              </td>
              <td className="px-3 py-2 text-sm text-muted">{auditActorLabel(entry.actor)}</td>
              <td className="px-3 py-2 mono text-sm text-muted">{entry.model ?? "—"}</td>
              <td className="px-3 py-2 mono text-sm text-muted whitespace-nowrap">
                {entry.prompt_version ? (
                  <>
                    {entry.prompt_version}
                    {entry.prompt_hash ? (
                      <span className="text-faint" title="Empreinte du prompt — garantit la reproductibilité">
                        {" "}
                        · {entry.prompt_hash.slice(0, 8)}
                      </span>
                    ) : null}
                  </>
                ) : (
                  "—"
                )}
              </td>
              <td className="py-2 pl-3 text-sm">
                <Detail entry={entry} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Detail({ entry }: { entry: AuditEntry }) {
  const detail = entry.detail ?? {};
  const asText = (key: string): string | undefined => {
    const value = detail[key];
    return typeof value === "string" && value.trim() !== "" ? value : undefined;
  };

  if (entry.event_type === "verdict") {
    const value = asText("verdict");
    return (
      <span className="text-ink">
        {value ? verdictMeta(value).label : "verdict non détaillé"}
        {typeof detail.confidence === "number" ? (
          <span className="text-muted tnum"> · {Math.round(detail.confidence * 100)} %</span>
        ) : null}
      </span>
    );
  }

  if (entry.event_type === "security_override") {
    const reason = asText("reason");
    const final = asText("final_verdict");
    return (
      <span className="measure block text-muted">
        {reason ?? "Motif non détaillé."}
        {final ? (
          <span className="mt-0.5 block text-ink">
            Verdict imposé : {verdictMeta(final).label}
          </span>
        ) : null}
      </span>
    );
  }

  if (entry.event_type === "human_decision") {
    const human = asText("human_verdict");
    const comment = asText("comment");
    const analyste = asText("analyst");
    return (
      <span className="measure block">
        <span className="text-ink">
          {detail.validated === false ? "Verdict rejeté" : "Verdict validé"}
          {human ? ` — ${verdictMeta(human).label}` : ""}
        </span>
        <span className="mt-0.5 block text-xs text-faint">
          {analyste ? `Déclaré par ${analyste}` : "Aucune identité déclarée"}
          {detail.analyst_verified === true ? " (vérifiée)" : " — non authentifiée"}
        </span>
        {comment ? <span className="mt-0.5 block text-muted">« {comment} »</span> : null}
      </span>
    );
  }

  const keys = Object.keys(detail);
  if (keys.length === 0) return <span className="text-faint">—</span>;
  return <span className="mono break-all text-muted">{JSON.stringify(detail)}</span>;
}
