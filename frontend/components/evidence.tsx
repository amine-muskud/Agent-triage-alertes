"use client";

import type { Alert } from "@/lib/api";
import {
  accessSummary,
  binaryName,
  extractEvidence,
  formatDateTimePrecise,
  isSystemPath,
  sortEvidence,
  type AccessMask,
  type Evidence,
} from "@/lib/domain";

import { IconWarning } from "./icons";
import { EmptyState } from "./primitives";

export function Evidence({ alerts }: { alerts: Alert[] }) {
  if (!alerts?.length) {
    return (
      <EmptyState
        title="Aucune alerte rattachée"
        message="Ce cas ne contient aucune alerte exploitable. Sans événement source, il n'y a pas de preuve à examiner."
      />
    );
  }

  const items = sortEvidence(alerts.map(extractEvidence));
  const access = items.filter((item): item is Extract<Evidence, { kind: "process-access" }> =>
    item.kind === "process-access",
  );
  const creations = items.filter((item): item is Extract<Evidence, { kind: "process-create" }> =>
    item.kind === "process-create",
  );
  const others = items.filter((item) => item.kind === "other");

  return (
    <div className="space-y-8">
      {access.length > 0 ? <ProcessAccessTable items={access} /> : null}
      {creations.map((item) => (
        <ProcessCreateBlock key={item.sourceId} item={item} />
      ))}
      {others.map((item) => (
        <OtherBlock key={item.sourceId} item={item as Extract<Evidence, { kind: "other" }> } />
      ))}
    </div>
  );
}


function ProcessAccessTable({
  items,
}: {
  items: Extract<Evidence, { kind: "process-access" }>[];
}) {
  const hosts = new Set(items.map((item) => item.host).filter(Boolean));
  const showHost = hosts.size > 1;

  return (
    <div>
      <h3 className="text-sm font-medium text-ink">
        Accès à un processus{" "}
        <span className="font-normal text-muted">
          — {items.length} événement{items.length > 1 ? "s" : ""} Sysmon 10
        </span>
      </h3>

      <div className="mt-2 overflow-x-auto">
        <table className="w-full min-w-[720px] border-collapse text-left">
          <thead>
            <tr className="border-b border-line text-xs text-muted">
              <th scope="col" className="py-2 pr-3 font-medium">Processus source</th>
              <th scope="col" className="px-3 py-2 font-medium">Processus cible</th>
              <th scope="col" className="px-3 py-2 font-medium">Droits obtenus</th>
              {showHost ? <th scope="col" className="px-3 py-2 font-medium">Hôte</th> : null}
              <th scope="col" className="py-2 pl-3 font-medium">Horodatage</th>
            </tr>
          </thead>
          <tbody>
            {items.map((item) => (
              <tr key={item.sourceId} className="border-b border-line align-top">
                <td className="py-2 pr-3">
                  <ProcessName path={item.sourceImage} />
                </td>
                <td className="px-3 py-2">
                  <ProcessName path={item.targetImage} />
                </td>
                <td className="px-3 py-2">
                  <AccessRights mask={item.mask} />
                </td>
                {showHost ? (
                  <td className="px-3 py-2 mono text-sm text-muted">{item.host ?? "—"}</td>
                ) : null}
                <td className="py-2 pl-3 text-sm text-muted tnum whitespace-nowrap">
                  {formatDateTimePrecise(item.timestamp)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <p className="measure mt-2.5 text-xs text-faint">
        Tri par droits obtenus, jamais par valeur du masque. <span className="mono">GrantedAccess</span>{" "}
        est un masque de bits : <span className="mono">0x1010</span> contient{" "}
        <span className="mono">PROCESS_VM_READ</span>
        {" — la lecture de la mémoire d'un autre processus, signature d'un vol de credentials — alors que "}
        <span className="mono">0x2000</span>, numériquement supérieur, ne l&apos;a pas.
      </p>
    </div>
  );
}

function AccessRights({ mask }: { mask: AccessMask | null }) {
  if (!mask) return <span className="text-faint">—</span>;

  return (
    <div className="min-w-0">
      <p className="flex flex-wrap items-center gap-2">
        <code className="mono text-ink">{mask.raw}</code>
        {mask.isMemoryRead ? (
          <span
            className="inline-flex items-center gap-1 rounded-sm border px-1.5 py-0.5 text-micro font-semibold"
            style={{
              color: "var(--sev-critical)",
              borderColor: "var(--sev-critical)",
              background: "var(--tint-critical)",
            }}
          >
            <IconWarning size={11} />
            LECTURE MÉMOIRE
          </span>
        ) : (
          <span className="text-sm text-muted">{accessSummary(mask)}</span>
        )}
      </p>
      {mask.rights.length > 0 ? (
        <p className="mono mt-0.5 text-micro text-faint break-words">{mask.rights.join(" · ")}</p>
      ) : !mask.parsed ? (
        <p className="mt-0.5 text-micro text-high">Masque illisible — valeur affichée telle quelle.</p>
      ) : null}
    </div>
  );
}


function ProcessCreateBlock({
  item,
}: {
  item: Extract<Evidence, { kind: "process-create" }>;
}) {
  return (
    <div>
      <h3 className="text-sm font-medium text-ink">
        Création de processus <span className="font-normal text-muted">— Sysmon 1</span>
      </h3>

      <div className="mt-2 space-y-3 rounded-md border border-line bg-surface p-3">
        <p className="flex flex-wrap items-center gap-2 text-base">
          <ProcessName path={item.parentImage} />
          <span aria-hidden="true" className="text-faint">
            →
          </span>
          <ProcessName path={item.image} />
        </p>

        {item.commandLine ? <CommandLine label="Ligne de commande" value={item.commandLine} /> : null}
        {item.parentCommandLine ? (
          <CommandLine label="Ligne de commande du parent" value={item.parentCommandLine} />
        ) : null}

        <dl className="flex flex-wrap gap-x-6 gap-y-1.5 border-t border-line pt-2.5 text-sm">
          <Meta label="Utilisateur" value={item.accountUser ?? item.user} mono />
          <Meta label="Intégrité" value={item.integrityLevel} />
          <Meta label="Répertoire" value={item.currentDirectory} mono />
          <Meta label="Hôte" value={item.host} mono />
          <Meta label="Horodatage" value={formatDateTimePrecise(item.timestamp)} />
        </dl>
      </div>
    </div>
  );
}

function CommandLine({ label, value }: { label: string; value: string }) {
  const long = value.length > 400;
  return (
    <div>
      <p className="text-xs text-muted">
        {label}
        {long ? (
          <span className="ml-2 text-faint">
            {`— ${value.length} caractères, probablement encodée`}
          </span>
        ) : null}
      </p>
      <pre className="mono mt-1 max-h-48 overflow-auto rounded-sm border border-line bg-canvas px-2.5 py-2 text-sm text-ink whitespace-pre-wrap break-all">
        {value}
      </pre>
    </div>
  );
}


function OtherBlock({ item }: { item: Extract<Evidence, { kind: "other" }> }) {
  return (
    <div>
      <h3 className="text-sm font-medium text-ink">
        Événement <span className="mono">{item.eventCode}</span>{" "}
        <span className="font-normal text-muted">— type non modélisé par l&apos;interface</span>
      </h3>

      {item.fields.length > 0 ? (
        <dl className="mt-2 space-y-1.5 rounded-md border border-line bg-surface p-3 text-sm">
          {item.fields.map(([key, value]) => (
            <div key={key} className="flex flex-wrap gap-2">
              <dt className="mono shrink-0 text-muted">{key}</dt>
              <dd className="mono min-w-0 break-all text-ink">{value}</dd>
            </div>
          ))}
        </dl>
      ) : (
        <p className="measure mt-2 text-sm text-muted">
          Aucun champ exploitable extrait de cet événement. Le document brut existe côté API mais
          l&apos;interface ne sait pas encore quoi en montrer d&apos;utile — plutôt que d&apos;afficher
          plusieurs kilo-octets de JSON, elle le signale.
        </p>
      )}

      {item.reason ? <p className="measure mt-2 text-sm text-muted">{item.reason}</p> : null}
    </div>
  );
}


function ProcessName({ path }: { path?: string }) {
  if (!path) return <span className="text-faint">—</span>;
  const unusual = !isSystemPath(path) && /\\windows\\/i.test(path);

  return (
    <span className="inline-flex items-baseline gap-1.5" title={path}>
      <code className="mono text-ink">{binaryName(path)}</code>
      {unusual ? (
        <span className="text-micro text-high" title={`Hors des répertoires système : ${path}`}>
          hors système32
        </span>
      ) : null}
    </span>
  );
}

function Meta({ label, value, mono }: { label: string; value?: string; mono?: boolean }) {
  if (!value) return null;
  return (
    <span className="flex min-w-0 gap-1.5">
      <dt className="shrink-0 text-muted">{label}</dt>
      <dd className={`min-w-0 break-all text-ink ${mono ? "mono" : ""}`}>{value}</dd>
    </span>
  );
}
