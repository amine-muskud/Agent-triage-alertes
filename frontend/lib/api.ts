export const API_BASE =
  process.env.NEXT_PUBLIC_API_BASE?.replace(/\/+$/, "") ?? "http://localhost:8000";

export const CLIENT_ID = process.env.NEXT_PUBLIC_CLIENT_ID ?? "client-lab-01";


export type SeverityKey = "critical" | "high" | "medium" | "low";
export type VerdictKey = "true_positive" | "false_positive" | "needs_investigation";
export type CaseStatus = "pending" | "done";

export type CaseSummary = {
  id: number;
  rule_name: string;
  severity: string;
  occurrence_count: number;
  first_seen: string;
  last_seen: string;
  status: string;
  verdict?: string | null;
  confidence?: number | null;
  verdict_severity?: string | null;
  human_verdict?: string | null;
  validated_at?: string | null;
  security_override_count?: number | null;
};

export type CaseRecord = CaseSummary & {
  client_id: string;
  fingerprint: string;
  created_at: string;
};

export type Step = {
  n: number;
  action?: string | null;
  tool?: string | null;
  params?: Record<string, unknown> | null;
  thought?: string | null;
  observation?: string | null;
  open_questions?: string[] | null;
};

export type Verdict = {
  verdict: string;
  confidence: number;
  severity: string;
  rationale: string;
  mitre: string[];
  recommendations: string[];
  steps: Step[];
  stopped_reason: string;
  total_tokens: number;
  model: string | null;
  created_at: string;
  security_override?: string | null;
  output_anomalies?: string[] | null;
};

export type RawEvent = {
  winlog?: {
    event_id?: number;
    channel?: string;
    computer_name?: string;
    provider_name?: string;
    event_data?: Record<string, unknown>;
  };
  event?: { code?: string; action?: string; category?: string[]; type?: string[] };
  [key: string]: unknown;
};

export type Alert = {
  source_id: string;
  rule_name: string;
  severity: string;
  alert_timestamp: string;
  entities?: { host?: string; user?: string } | null;
  raw?: RawEvent | null;
};

export type AuditEntry = {
  id: number;
  event_type: string;
  case_id: number | null;
  actor: string;
  model: string | null;
  prompt_version: string | null;
  prompt_hash: string | null;
  detail: Record<string, unknown> | null;
  created_at: string;
};

export type CaseDetail = {
  client_id: string;
  case: CaseRecord;
  alerts: Alert[];
  verdict: Verdict | null;
  audit: AuditEntry[];
};

export type Stats = {
  client_id: string;
  total_alerts: number;
  total_cases: number;
  by_severity?: Record<string, number>;
  by_status?: Record<string, number>;
  by_verdict?: Record<string, number>;
  human?: { reviewed: number; agreed: number; corrected: number };
};

export type RunState = {
  run_id: string;
  client_id: string;
  status: string;
  started_at: string;
  finished_at: string | null;
  queued_at_start: number;
  processed: number;
  current_case_id: number | null;
  last_verdict: string | null;
  error: string | null;
};

export type RunStatus = {
  client_id: string;
  queue: { pending: number; analyzing: number; done: number };
  running: boolean;
  run: RunState | null;
};

export type EvalCase = {
  gold_id: string;
  title: string;
  expected: string;
  got: string;
  correct: boolean;
  grave_error: boolean;
  costly_error: boolean;
  forbidden_hit: boolean;
  confidence: number;
  expected_mitre: string[];
  got_mitre: string[];
  mitre_precision: number;
  mitre_recall: number;
};

export type Evaluation = {
  client_id: string;
  evaluated: number;
  skipped: { gold_id: string; title: string; case_id?: number; raison: string }[];
  correct: number;
  accuracy: number | null;
  grave_errors: number;
  costly_errors: number;
  forbidden_hits: number;
  mitre: {
    evaluable: number;
    at_least_one: number;
    precision: number;
    recall: number;
    benign_cases: number;
    benign_with_techniques: number;
    techniques_on_benign: number;
  } | null;
  cases: EvalCase[];
};

export type CollectResult = {
  since: string;
  since_origin: string;
  fetched: number;
  new_alerts: number;
  duplicates: number;
  new_cases: number;
  attached: number;
  case_ids: number[];
  error: string | null;
};

export type CollectorState = {
  client_id: string;
  interval_seconds: number;
  status: string;
  started_at: string;
  stopped_at: string | null;
  polls: number;
  last_poll_at: string | null;
  last_result: CollectResult | null;
  total_new_alerts: number;
  total_new_cases: number;
  consecutive_errors: number;
  error: string | null;
};

export type CollectStatus = {
  client_id: string;
  running: boolean;
  collector: CollectorState | null;
  next_since: string;
  next_since_origin: string;
};

export type ModelInfo = {
  id: string;
  name: string;
  owned_by: string | null;
  context_window: number;
  max_output: number | null;
  features: string[];
  reasoning: boolean;
  tpm: number | null;
};

export type ModelCatalogue = {
  client_id: string;
  default: string;
  fallback: string | null;
  models: ModelInfo[];
};

export type AskResult = {
  answer: string;
  model: string;
  tokens: number;
  prompt_version: string;
  flags: string[];
};

export type FeedbackPayload = {
  validated: boolean;
  human_verdict?: string | null;
  comment?: string | null;
  analyst?: string | null;
  memory_id?: number;
};

export type FeedbackResult = {
  status: string;
  case_id: number;
  memory_id: number;
};


export class ApiError extends Error {
  readonly status: number;
  readonly detail: string | null;

  constructor(status: number, detail: string | null, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
  }

  get isOffline(): boolean {
    return this.status === 0;
  }

  get isNotFound(): boolean {
    return this.status === 404;
  }
}

function describe(status: number, detail: string | null): string {
  if (status === 0) {
    return `API injoignable sur ${API_BASE}. Vérifier qu'uvicorn tourne sur le port 8000.`;
  }
  if (detail) return detail;
  if (status === 404) return "Ressource introuvable.";
  if (status >= 500) return `Erreur interne du backend (${status}).`;
  return `Requête refusée par l'API (${status}).`;
}

async function readDetail(response: Response): Promise<string | null> {
  try {
    const body: unknown = await response.json();
    if (body && typeof body === "object" && "detail" in body) {
      const detail = (body as { detail: unknown }).detail;
      if (typeof detail === "string") return detail;
    }
  } catch {
  }
  return null;
}


async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const url = `${API_BASE}/clients/${encodeURIComponent(CLIENT_ID)}${path}`;

  let response: Response;
  try {
    response = await fetch(url, { cache: "no-store", ...init });
  } catch (cause) {
    if (cause instanceof DOMException && cause.name === "AbortError") throw cause;
    throw new ApiError(0, null, describe(0, null));
  }

  if (!response.ok) {
    const detail = await readDetail(response);
    throw new ApiError(response.status, detail, describe(response.status, detail));
  }

  return response.json() as Promise<T>;
}


export async function listCases(signal?: AbortSignal): Promise<CaseSummary[]> {
  const payload = await request<{ cases?: CaseSummary[] }>("/cases", { signal });
  return Array.isArray(payload?.cases) ? payload.cases : [];
}

export function getCase(id: number | string, signal?: AbortSignal): Promise<CaseDetail> {
  return request<CaseDetail>(`/cases/${encodeURIComponent(String(id))}`, { signal });
}

export function getStats(signal?: AbortSignal): Promise<Stats> {
  return request<Stats>("/stats", { signal });
}

export function sendFeedback(
  caseId: number | string,
  payload: FeedbackPayload,
  signal?: AbortSignal,
): Promise<FeedbackResult> {
  return request<FeedbackResult>(`/cases/${encodeURIComponent(String(caseId))}/feedback`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
    signal,
  });
}


export function startRun(
  replay = false,
  model?: string | null,
  signal?: AbortSignal,
): Promise<{ run: RunState }> {
  return request<{ run: RunState }>("/run", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ replay, model: model ?? null }),
    signal,
  });
}

export function listModels(signal?: AbortSignal): Promise<ModelCatalogue> {
  return request<ModelCatalogue>("/models", { signal });
}

export function stopRun(signal?: AbortSignal): Promise<{ run: RunState | null }> {
  return request<{ run: RunState | null }>("/run/stop", { method: "POST", signal });
}

export function getRunStatus(signal?: AbortSignal): Promise<RunStatus> {
  return request<RunStatus>("/run/status", { signal });
}

export function getEvaluation(signal?: AbortSignal): Promise<Evaluation> {
  return request<Evaluation>("/evaluation", { signal });
}

export function collectOnce(signal?: AbortSignal): Promise<{ result: CollectResult }> {
  return request<{ result: CollectResult }>("/collect/once", { method: "POST", signal });
}

export function startCollector(
  intervalSeconds?: number,
  signal?: AbortSignal,
): Promise<{ collector: CollectorState }> {
  return request<{ collector: CollectorState }>("/collect/start", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(intervalSeconds ? { interval_seconds: intervalSeconds } : {}),
    signal,
  });
}

export function stopCollector(signal?: AbortSignal): Promise<{ collector: CollectorState | null }> {
  return request<{ collector: CollectorState | null }>("/collect/stop", { method: "POST", signal });
}

export function getCollectStatus(signal?: AbortSignal): Promise<CollectStatus> {
  return request<CollectStatus>("/collect/status", { signal });
}

export function reanalyzeCase(
  caseId: number | string,
  model?: string | null,
  signal?: AbortSignal,
): Promise<{ case_id: number; run: RunState }> {
  return request<{ case_id: number; run: RunState }>(
    `/cases/${encodeURIComponent(String(caseId))}/reanalyze`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ model: model ?? null }),
      signal,
    },
  );
}

export function askAgent(
  caseId: number | string,
  question: string,
  history: { role: "user" | "assistant"; content: string }[] = [],
  signal?: AbortSignal,
): Promise<AskResult> {
  return request<AskResult>(`/cases/${encodeURIComponent(String(caseId))}/ask`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ question, history }),
    signal,
  });
}

export type StreamEvent = {
  type: string;
  run_id?: string;
  case_id?: number;
  at?: string;
  truncated?: boolean;
  [key: string]: unknown;
};

export function openStream(onEvent: (event: StreamEvent) => void): EventSource {
  const url = `${API_BASE}/clients/${encodeURIComponent(CLIENT_ID)}/stream`;
  const source = new EventSource(url);

  for (const nom of [
    "hello",
    "run_started",
    "case_started",
    "step",
    "case_done",
    "run_finished",
    "run_failed",
    "collect_started",
    "collect_done",
    "collect_stopped",
  ]) {
    source.addEventListener(nom, (event) => {
      try {
        onEvent({ ...JSON.parse((event as MessageEvent).data), type: nom });
      } catch {
      }
    });
  }

  return source;
}
