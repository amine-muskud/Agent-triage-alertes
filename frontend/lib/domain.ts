import type { Alert, AuditEntry, RawEvent, Step } from "./api";


export type SeverityMeta = {
  key: string;
  label: string;
  rank: number;
  level: number;
  color: string;
};

const SEVERITIES: Record<string, SeverityMeta> = {
  critical: { key: "critical", label: "CRITIQUE", rank: 4, level: 4, color: "var(--sev-critical)" },
  high:     { key: "high",     label: "ÉLEVÉ",    rank: 3, level: 3, color: "var(--sev-high)" },
  medium:   { key: "medium",   label: "MOYEN",    rank: 2, level: 2, color: "var(--sev-medium)" },
  low:      { key: "low",      label: "FAIBLE",   rank: 1, level: 1, color: "var(--sev-low)" },
};

export function severity(value: string | null | undefined): SeverityMeta {
  const key = String(value ?? "").trim().toLowerCase();
  return (
    SEVERITIES[key] ?? {
      key: key || "inconnue",
      label: (key || "INCONNUE").toUpperCase(),
      rank: 0,
      level: 0,
      color: "var(--faint)",
    }
  );
}

export const severityRank = (value: string | null | undefined): number => severity(value).rank;

export const SEVERITY_ORDER: SeverityMeta[] = [
  SEVERITIES.critical,
  SEVERITIES.high,
  SEVERITIES.medium,
  SEVERITIES.low,
];


export type VerdictMeta = {
  key: string;
  label: string;
  short: string;
  gloss: string;
  color: string;
  shape: "solid" | "hollow" | "half";
};

const VERDICTS: Record<string, VerdictMeta> = {
  true_positive: {
    key: "true_positive",
    label: "Menace confirmée",
    short: "Menace",
    gloss: "L'agent conclut à une activité malveillante réelle.",
    color: "var(--sev-critical)",
    shape: "solid",
  },
  false_positive: {
    key: "false_positive",
    label: "Faux positif",
    short: "Faux positif",
    gloss: "L'agent conclut à une activité légitime.",
    color: "var(--ok)",
    shape: "hollow",
  },
  needs_investigation: {
    key: "needs_investigation",
    label: "À investiguer — escalade humaine",
    short: "À investiguer",
    gloss: "L'agent ne tranche pas et demande un œil humain.",
    color: "var(--sev-high)",
    shape: "half",
  },
};

export function verdict(value: string | null | undefined): VerdictMeta {
  const key = String(value ?? "").trim().toLowerCase();
  return (
    VERDICTS[key] ?? {
      key: key || "inconnu",
      label: key || "Verdict inconnu",
      short: key || "Inconnu",
      gloss: "Valeur de verdict non reconnue par l'interface.",
      color: "var(--faint)",
      shape: "hollow",
    }
  );
}

export const VERDICT_CHOICES: VerdictMeta[] = [
  VERDICTS.true_positive,
  VERDICTS.false_positive,
  VERDICTS.needs_investigation,
];


export function caseStatus(value: string | null | undefined): { label: string; pending: boolean } {
  const key = String(value ?? "").trim().toLowerCase();
  if (key === "done") return { label: "Analysé", pending: false };
  if (key === "pending") return { label: "En attente", pending: true };
  if (key === "analyzing") return { label: "En cours", pending: true };
  return { label: key || "inconnu", pending: true };
}


export const cleanRuleName = (value: string | null | undefined): string =>
  String(value ?? "")
    .replace(/\s*\[Duplicate\]/gi, "")
    .replace(/\s+/g, " ")
    .trim();

export const binaryName = (path: string | null | undefined): string => {
  const value = String(path ?? "").trim();
  if (!value) return "—";
  return value.split(/[\\/]/).filter(Boolean).pop() ?? value;
};

export const isSystemPath = (path: string | null | undefined): boolean =>
  /^[a-z]:\\windows\\(system32|syswow64)\\/i.test(String(path ?? "").trim());


export function parseDate(value: string | null | undefined): Date | null {
  if (!value) return null;
  const text = String(value).trim();
  const normalised = /(?:Z|[+-]\d{2}:?\d{2})$/.test(text)
    ? text
    : `${text.replace(" ", "T")}Z`;
  const date = new Date(normalised);
  return Number.isNaN(date.getTime()) ? null : date;
}

const DATE_TIME = new Intl.DateTimeFormat("fr-FR", {
  day: "2-digit",
  month: "2-digit",
  year: "numeric",
  hour: "2-digit",
  minute: "2-digit",
});

const DATE_TIME_PRECISE = new Intl.DateTimeFormat("fr-FR", {
  day: "2-digit",
  month: "2-digit",
  year: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
});

export const formatDateTime = (value: string | null | undefined): string => {
  const date = parseDate(value);
  return date ? DATE_TIME.format(date) : "—";
};

export const formatDateTimePrecise = (value: string | null | undefined): string => {
  const date = parseDate(value);
  return date ? DATE_TIME_PRECISE.format(date) : "—";
};

const RELATIVE = new Intl.RelativeTimeFormat("fr-FR", { numeric: "auto" });
const UNITS: [Intl.RelativeTimeFormatUnit, number][] = [
  ["year", 31_536_000_000],
  ["month", 2_592_000_000],
  ["day", 86_400_000],
  ["hour", 3_600_000],
  ["minute", 60_000],
];

export function formatRelative(value: string | null | undefined, now: number): string {
  const date = parseDate(value);
  if (!date) return "—";
  const delta = date.getTime() - now;
  for (const [unit, ms] of UNITS) {
    if (Math.abs(delta) >= ms) return RELATIVE.format(Math.round(delta / ms), unit);
  }
  return "à l'instant";
}

export const formatConfidence = (value: number | null | undefined): string =>
  typeof value === "number" && Number.isFinite(value)
    ? `${Math.round(value * 100)} %`
    : "—";

export const formatCount = (value: number | null | undefined): string =>
  typeof value === "number" && Number.isFinite(value)
    ? new Intl.NumberFormat("fr-FR").format(value)
    : "—";


const PROCESS_RIGHTS: [number, string][] = [
  [0x0001, "PROCESS_TERMINATE"],
  [0x0002, "PROCESS_CREATE_THREAD"],
  [0x0004, "PROCESS_SET_SESSIONID"],
  [0x0008, "PROCESS_VM_OPERATION"],
  [0x0010, "PROCESS_VM_READ"],
  [0x0020, "PROCESS_VM_WRITE"],
  [0x0040, "PROCESS_DUP_HANDLE"],
  [0x0080, "PROCESS_CREATE_PROCESS"],
  [0x0100, "PROCESS_SET_QUOTA"],
  [0x0200, "PROCESS_SET_INFORMATION"],
  [0x0400, "PROCESS_QUERY_INFORMATION"],
  [0x0800, "PROCESS_SUSPEND_RESUME"],
  [0x1000, "PROCESS_QUERY_LIMITED_INFORMATION"],
  [0x2000, "PROCESS_SET_LIMITED_INFORMATION"],
  [0x0001_0000, "DELETE"],
  [0x0002_0000, "READ_CONTROL"],
  [0x0004_0000, "WRITE_DAC"],
  [0x0008_0000, "WRITE_OWNER"],
  [0x0010_0000, "SYNCHRONIZE"],
];

export const PROCESS_VM_READ = 0x0010;
const PROCESS_VM_WRITE = 0x0020;
const PROCESS_CREATE_THREAD = 0x0002;
const PROCESS_VM_OPERATION = 0x0008;
const PROCESS_DUP_HANDLE = 0x0040;
const PROCESS_TERMINATE = 0x0001;

export type AccessMask = {
  raw: string;
  value: number;
  parsed: boolean;
  rights: string[];
  isMemoryRead: boolean;
  isMemoryWrite: boolean;
  isRemoteThread: boolean;
  weight: number;
};

export function accessMask(value: unknown): AccessMask | null {
  if (value === null || value === undefined) return null;
  const raw = String(value).trim();
  if (!raw) return null;

  const parsedValue = Number.parseInt(raw.replace(/^0x/i, ""), 16);
  if (!Number.isFinite(parsedValue)) {
    return {
      raw,
      value: 0,
      parsed: false,
      rights: [],
      isMemoryRead: false,
      isMemoryWrite: false,
      isRemoteThread: false,
      weight: 0,
    };
  }

  const isMemoryRead = (parsedValue & PROCESS_VM_READ) !== 0;
  const isMemoryWrite = (parsedValue & PROCESS_VM_WRITE) !== 0;
  const isRemoteThread = (parsedValue & PROCESS_CREATE_THREAD) !== 0;

  let weight = 0;
  if (isMemoryRead) weight += 100;
  if (isMemoryWrite) weight += 60;
  if (isRemoteThread) weight += 50;
  if (parsedValue & PROCESS_VM_OPERATION) weight += 20;
  if (parsedValue & PROCESS_DUP_HANDLE) weight += 15;
  if (parsedValue & PROCESS_TERMINATE) weight += 10;

  return {
    raw,
    value: parsedValue,
    parsed: true,
    rights: PROCESS_RIGHTS.filter(([bit]) => (parsedValue & bit) !== 0).map(([, name]) => name),
    isMemoryRead,
    isMemoryWrite,
    isRemoteThread,
    weight,
  };
}

const PROCESS_SET_BITS = 0x0100 | 0x0200 | 0x2000;
const PROCESS_QUERY_BITS = 0x0400 | 0x1000;

export function accessSummary(mask: AccessMask | null): string {
  if (!mask) return "—";
  if (!mask.parsed) return "masque illisible";
  if (mask.isMemoryRead) return "lecture de la mémoire du processus cible";
  if (mask.isMemoryWrite) return "écriture dans la mémoire du processus cible";
  if (mask.isRemoteThread) return "création de thread distant";
  if (mask.value & PROCESS_DUP_HANDLE) return "duplication de handle";
  if (mask.value & PROCESS_TERMINATE) return "arrêt du processus";
  if (mask.value & PROCESS_SET_BITS) return "modification d'informations";
  if (mask.value & PROCESS_QUERY_BITS) return "consultation d'informations";
  if (mask.rights.length === 0) return "aucun droit reconnu";
  return "droits sans effet mémoire";
}


const text = (data: Record<string, unknown> | undefined, key: string): string | undefined => {
  const value = data?.[key];
  if (value === null || value === undefined) return undefined;
  const asText = String(value).trim();
  return asText === "" ? undefined : asText;
};

type EvidenceBase = {
  sourceId: string;
  timestamp: string;
  host?: string;
  user?: string;
  eventCode: string;
  riskScore?: number;
  reason?: string;
};

export type Evidence =
  | (EvidenceBase & {
      kind: "process-access";
      sourceImage?: string;
      targetImage?: string;
      mask: AccessMask | null;
      callTrace?: string;
    })
  | (EvidenceBase & {
      kind: "process-create";
      image?: string;
      commandLine?: string;
      parentImage?: string;
      parentCommandLine?: string;
      accountUser?: string;
      integrityLevel?: string;
      currentDirectory?: string;
    })
  | (EvidenceBase & { kind: "other"; fields: [string, string][] });

const FALLBACK_FIELDS = [
  "Image",
  "CommandLine",
  "TargetImage",
  "SourceImage",
  "User",
  "TargetFilename",
  "DestinationIp",
  "QueryName",
];

export function extractEvidence(alert: Alert): Evidence {
  const raw: RawEvent = alert.raw ?? {};
  const data = raw.winlog?.event_data as Record<string, unknown> | undefined;
  const eventCode = String(raw.event?.code ?? raw.winlog?.event_id ?? "").trim();

  const riskRaw = raw["kibana.alert.risk_score"];
  const base: EvidenceBase = {
    sourceId: alert.source_id,
    timestamp: alert.alert_timestamp,
    host: alert.entities?.host ?? text(data, "Hostname"),
    user: alert.entities?.user ?? text(data, "User"),
    eventCode: eventCode || "?",
    riskScore: typeof riskRaw === "number" ? riskRaw : undefined,
    reason: typeof raw["kibana.alert.reason"] === "string"
      ? (raw["kibana.alert.reason"] as string)
      : undefined,
  };

  if (eventCode === "10") {
    return {
      ...base,
      kind: "process-access",
      sourceImage: text(data, "SourceImage"),
      targetImage: text(data, "TargetImage"),
      mask: accessMask(data?.GrantedAccess),
      callTrace: text(data, "CallTrace"),
    };
  }

  if (eventCode === "1") {
    return {
      ...base,
      kind: "process-create",
      image: text(data, "Image"),
      commandLine: text(data, "CommandLine"),
      parentImage: text(data, "ParentImage"),
      parentCommandLine: text(data, "ParentCommandLine"),
      accountUser: text(data, "User"),
      integrityLevel: text(data, "IntegrityLevel"),
      currentDirectory: text(data, "CurrentDirectory"),
    };
  }

  const fields = FALLBACK_FIELDS.map((key) => [key, text(data, key)] as const)
    .filter((entry): entry is readonly [string, string] => entry[1] !== undefined)
    .map(([key, value]) => [key, value] as [string, string]);

  return { ...base, kind: "other", fields };
}

export function sortEvidence(items: Evidence[]): Evidence[] {
  return [...items].sort((a, b) => {
    const weightA = a.kind === "process-access" ? (a.mask?.weight ?? 0) : 0;
    const weightB = b.kind === "process-access" ? (b.mask?.weight ?? 0) : 0;
    if (weightA !== weightB) return weightB - weightA;
    const timeA = parseDate(a.timestamp)?.getTime() ?? 0;
    const timeB = parseDate(b.timestamp)?.getTime() ?? 0;
    return timeB - timeA;
  });
}


export type TraceStep = Step & {
  gapBefore: number;
  isConclusion: boolean;
};

export function readTrace(steps: Step[] | null | undefined): TraceStep[] {
  if (!Array.isArray(steps) || steps.length === 0) return [];
  const ordered = [...steps].sort((a, b) => (a?.n ?? 0) - (b?.n ?? 0));

  let previous = 0;
  return ordered.map((step) => {
    const n = typeof step.n === "number" ? step.n : previous + 1;
    const gapBefore = Math.max(0, n - previous - 1);
    previous = n;
    return {
      ...step,
      n,
      gapBefore,
      isConclusion: String(step.action ?? "").toLowerCase() === "conclude",
    };
  });
}

const TOOL_LABELS: Record<string, string> = {
  inspect_raw_events: "Inspection des événements bruts",
  query_entity_history: "Historique de l'entité",
};

export const toolLabel = (tool: string | null | undefined): string => {
  const key = String(tool ?? "").trim();
  if (!key) return "";
  return TOOL_LABELS[key] ?? key;
};

const STOP_REASONS: Record<string, string> = {
  convergence: "convergence — plus de question ouverte significative",
  budget: "budget épuisé — plafond d'itérations ou de tokens atteint",
  error: "interruption sur erreur",
};

export const stopReasonLabel = (reason: string | null | undefined): string => {
  const key = String(reason ?? "").trim().toLowerCase();
  return STOP_REASONS[key] ?? key ?? "";
};


const detailString = (entry: AuditEntry, key: string): string | undefined => {
  const value = entry.detail?.[key];
  return typeof value === "string" && value.trim() !== "" ? value : undefined;
};

export type SecurityOverride = {
  id: number;
  reason: string;
  finalVerdict?: string;
  createdAt: string;
};

export function securityOverrides(audit: AuditEntry[] | null | undefined): SecurityOverride[] {
  if (!Array.isArray(audit)) return [];
  return audit
    .filter((entry) => entry.event_type === "security_override")
    .map((entry) => ({
      id: entry.id,
      reason: detailString(entry, "reason") ?? "Garde-fou déclenché, motif non détaillé.",
      finalVerdict: detailString(entry, "final_verdict"),
      createdAt: entry.created_at,
    }));
}

const OVERRIDE_WINDOW_MS = 10_000;

export function classifyOverrides(
  overrides: SecurityOverride[],
  verdictCreatedAt: string | null | undefined,
): { current: SecurityOverride[]; historical: SecurityOverride[] } {
  const reference = parseDate(verdictCreatedAt)?.getTime();
  if (reference === undefined) {
    return { current: [], historical: overrides };
  }

  const current: SecurityOverride[] = [];
  const historical: SecurityOverride[] = [];
  for (const override of overrides) {
    const at = parseDate(override.createdAt)?.getTime();
    if (at !== undefined && Math.abs(at - reference) <= OVERRIDE_WINDOW_MS) current.push(override);
    else historical.push(override);
  }
  return { current, historical };
}

export type HumanDecision = {
  id: number;
  validated: boolean;
  humanVerdict?: string;
  comment?: string;
  memoryId?: number;
  createdAt: string;
  analyst?: string;
};

export function latestHumanDecision(
  audit: AuditEntry[] | null | undefined,
): HumanDecision | null {
  if (!Array.isArray(audit)) return null;
  const entries = audit
    .filter((entry) => entry.event_type === "human_decision" || entry.actor === "human")
    .sort(
      (a, b) =>
        (parseDate(b.created_at)?.getTime() ?? 0) - (parseDate(a.created_at)?.getTime() ?? 0),
    );

  const entry = entries[0];
  if (!entry) return null;

  const memoryId = entry.detail?.memory_id;
  return {
    id: entry.id,
    validated: entry.detail?.validated !== false,
    humanVerdict: detailString(entry, "human_verdict"),
    comment: detailString(entry, "comment"),
    memoryId: typeof memoryId === "number" ? memoryId : undefined,
    createdAt: entry.created_at,
    analyst: detailString(entry, "analyst"),
  };
}

export function aiVerdictHistory(audit: AuditEntry[] | null | undefined): AuditEntry[] {
  if (!Array.isArray(audit)) return [];
  return audit
    .filter((entry) => entry.event_type === "verdict" && entry.actor === "ai")
    .sort(
      (a, b) =>
        (parseDate(b.created_at)?.getTime() ?? 0) - (parseDate(a.created_at)?.getTime() ?? 0),
    );
}

export const auditEventLabel = (eventType: string): string =>
  ({
    verdict: "Verdict de l'agent",
    security_override: "Garde-fou déclenché",
    human_decision: "Décision analyste",
    prompt_injection: "Tentative d'injection détectée",
    output_anomaly: "Sortie aberrante normalisée",
  })[eventType] ?? eventType;

export const auditActorLabel = (actor: string): string =>
  ({ ai: "Agent IA", human: "Analyste", system: "Système" })[actor] ?? actor;


export type NarratedStep = TraceStep & {
  motivatedBy: string[];
  previousN: number | null;
  newQuestions: string[];
};

export function narrateTrace(steps: Step[] | null | undefined): NarratedStep[] {
  const trace = readTrace(steps);
  let previous: TraceStep | null = null;

  return trace.map((step) => {
    const before = previous?.open_questions ?? [];
    const now = step.open_questions ?? [];
    const known = new Set(before.map((q) => q.trim().toLowerCase()));
    const narrated: NarratedStep = {
      ...step,
      motivatedBy: step.isConclusion ? [] : before,
      previousN: previous?.n ?? null,
      newQuestions: now.filter((q) => !known.has(q.trim().toLowerCase())),
    };
    previous = step;
    return narrated;
  });
}

export type AlertTrigger = {
  reason?: string;
  riskScore?: number;
  ruleDescription?: string;
  mitreFromRule: string[];
};

export function readTrigger(alert: Alert | undefined): AlertTrigger {
  const raw = (alert?.raw ?? {}) as Record<string, unknown>;
  const text = (key: string): string | undefined => {
    const value = raw[key];
    return typeof value === "string" && value.trim() !== "" ? value : undefined;
  };
  const risk = raw["kibana.alert.risk_score"];

  const threat = raw["kibana.alert.rule.threat"];
  const mitreFromRule: string[] = [];
  if (Array.isArray(threat)) {
    for (const entry of threat) {
      const techniques = (entry as { technique?: unknown })?.technique;
      if (!Array.isArray(techniques)) continue;
      for (const technique of techniques) {
        const id = (technique as { id?: unknown })?.id;
        if (typeof id === "string") mitreFromRule.push(id);
      }
    }
  }

  return {
    reason: text("kibana.alert.reason"),
    riskScore: typeof risk === "number" ? risk : undefined,
    ruleDescription: text("kibana.alert.rule.description"),
    mitreFromRule: Array.from(new Set(mitreFromRule)),
  };
}


export type CaseInsight = {
  verdict?: string;
  confidence?: number;
  verdictSeverity?: string;
  reviewed: boolean;
  overrideCount: number;
};

export function insightFromSummary(row: {
  verdict?: string | null;
  confidence?: number | null;
  verdict_severity?: string | null;
  human_verdict?: string | null;
  validated_at?: string | null;
  security_override_count?: number | null;
}): CaseInsight {
  return {
    verdict: row.verdict ?? undefined,
    confidence: typeof row.confidence === "number" ? row.confidence : undefined,
    verdictSeverity: row.verdict_severity ?? undefined,
    reviewed: Boolean(row.human_verdict || row.validated_at),
    overrideCount: Number(row.security_override_count ?? 0),
  };
}


export type FiltresFile = {
  recherche: string;
  gravites: string[];
  verdicts: string[];
  suivi: string[];
  occurrencesMin: number;
  vuDepuis: string;
};

export const FILTRES_VIDES: FiltresFile = {
  recherche: "",
  gravites: [],
  verdicts: [],
  suivi: [],
  occurrencesMin: 0,
  vuDepuis: "",
};

export function normaliser(texte: string): string {
  return (texte ?? "")
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .trim();
}

export function filtresActifs(f: FiltresFile): boolean {
  return (
    f.recherche.trim() !== "" ||
    f.gravites.length > 0 ||
    f.verdicts.length > 0 ||
    f.suivi.length > 0 ||
    f.occurrencesMin > 0 ||
    f.vuDepuis !== ""
  );
}

export function nombreFiltresActifs(f: FiltresFile): number {
  return (
    (f.recherche.trim() !== "" ? 1 : 0) +
    (f.gravites.length > 0 ? 1 : 0) +
    (f.verdicts.length > 0 ? 1 : 0) +
    (f.suivi.length > 0 ? 1 : 0) +
    (f.occurrencesMin > 0 ? 1 : 0) +
    (f.vuDepuis !== "" ? 1 : 0)
  );
}

export function suiviDuCas(row: {
  status: string;
  human_verdict?: string | null;
  validated_at?: string | null;
}): "en-attente" | "revu" | "a-revoir" {
  if (caseStatus(row.status).pending) return "en-attente";
  return insightFromSummary(row).reviewed ? "revu" : "a-revoir";
}

export function filtrerCas<
  T extends {
    id: number;
    rule_name: string;
    severity: string;
    status: string;
    occurrence_count: number;
    last_seen: string;
    verdict?: string | null;
    human_verdict?: string | null;
    validated_at?: string | null;
  },
>(cas: T[], f: FiltresFile): T[] {
  const requete = normaliser(f.recherche);
  const depuis = f.vuDepuis ? Date.parse(`${f.vuDepuis}T00:00:00`) : null;

  return cas.filter((c) => {
    if (requete) {
      const cible = normaliser(
        `${cleanRuleName(c.rule_name)} ${c.rule_name} ${c.id} cas ${c.id}`,
      );
      if (!cible.includes(requete)) return false;
    }

    if (f.gravites.length > 0 && !f.gravites.includes(severity(c.severity).key)) {
      return false;
    }

    if (f.verdicts.length > 0) {
      const v = caseStatus(c.status).pending ? "pending" : c.verdict ?? "sans-verdict";
      if (!f.verdicts.includes(v)) return false;
    }

    if (f.suivi.length > 0 && !f.suivi.includes(suiviDuCas(c))) return false;

    if (f.occurrencesMin > 0 && (c.occurrence_count ?? 0) < f.occurrencesMin) {
      return false;
    }

    if (depuis !== null) {
      const vu = Date.parse(c.last_seen);
      if (Number.isFinite(vu) && vu < depuis) return false;
    }

    return true;
  });
}
