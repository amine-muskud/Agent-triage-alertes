"use client";

import * as React from "react";

import { formatCount } from "@/lib/domain";

export function Figure({
  label,
  value,
  note,
  icon,
  tone,
}: {
  label: string;
  value: number | string;
  note?: string;
  icon?: React.ReactNode;
  tone?: "default" | "accent" | "critical" | "ok";
}) {
  const couleur = {
    accent: "var(--accent)",
    critical: "var(--sev-critical)",
    ok: "var(--ok)",
    default: "var(--ink)",
  }[tone ?? "default"];
  return (
    <div className="min-w-[152px]">
      <dt className="flex items-center gap-1.5 text-xs text-muted">
        {icon ? <span className="text-muted">{icon}</span> : null}
        {label}
      </dt>
      <dd className="mt-1 text-figure font-semibold tnum" style={{ color: couleur }}>
        {typeof value === "number" ? formatCount(value) : value}
      </dd>
      {note ? <p className="mt-0.5 text-xs text-faint">{note}</p> : null}
    </div>
  );
}

export type DistributionRow = {
  key: string;
  label: React.ReactNode;
  count: number;
  color: string;
};

export function Distribution({
  rows,
  total,
  labelWidth = 190,
}: {
  rows: DistributionRow[];
  total: number;
  labelWidth?: number;
}) {
  const max = Math.max(1, ...rows.map((row) => row.count));

  return (
    <table className="w-full max-w-3xl border-collapse text-left">
      <thead className="sr-only">
        <tr>
          <th scope="col">Catégorie</th>
          <th scope="col">Proportion</th>
          <th scope="col">Effectif</th>
          <th scope="col">Part</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((row) => (
          <tr key={row.key}>
            <th
              scope="row"
              className="py-1.5 pr-4 font-normal whitespace-nowrap"
              style={{ width: labelWidth }}
            >
              {row.label}
            </th>
            <td className="py-1.5">
              <div className="h-2 w-full rounded-sm bg-raised" role="presentation">
                <div
                  className="h-2 rounded-r-sm transition-[width] duration-[var(--dur)]"
                  style={{
                    width: `${(row.count / max) * 100}%`,
                    background: row.color,
                    opacity: row.count === 0 ? 0 : 1,
                  }}
                />
              </div>
            </td>
            <td className="w-14 py-1.5 pl-4 text-right text-ink tnum">{row.count}</td>
            <td className="w-16 py-1.5 pl-2 text-right text-muted tnum">
              {total > 0 ? `${Math.round((row.count / total) * 100)} %` : "—"}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
