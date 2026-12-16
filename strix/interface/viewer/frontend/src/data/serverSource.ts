import { viewerHeaders } from "@/lib/offline";
import type { Vulnerability } from "@/types/issues";
import {
  parseRunJson,
  parseOneVulnerability,
  type ParsedRunSummary,
} from "@/lib/local-run-parser";

/**
 * Data seam for the local viewer: fetches against the local Python server's
 * JSON endpoints (same origin, relative URLs), producing the in-memory
 * `LoadedRun` shape the UI renders plus a `finished` flag driving live polling.
 *
 * The server serves a live in-progress run and a finished one identically; the
 * only signal is `run.finished`.
 */

/** A transcript agent as emitted by GET /api/transcript (already parsed). */
export interface TranscriptAgent {
  id: string;
  name: string;
  parent_id: string | null;
  status: string;
  created_at: string;
  updated_at: string;
}

/** Chat/tool event data as emitted by GET /api/transcript. */
export interface TranscriptEvent {
  id: string;
  type: "chat" | "tool";
  agent_id: string;
  timestamp: string;
  version: number;
  data: Record<string, unknown>;
}

export interface Transcript {
  agents: TranscriptAgent[];
  events: TranscriptEvent[];
  approval_history?: ApprovalHistoryEntry[];
}

export interface ApprovalHistoryEntry {
  agent_id: string;
  content: string;
  timestamp: string;
  summary?: string;
}

export interface PendingApproval {
  approval_id: string;
  agent_id: string;
  agent_name: string;
  reason: string | null;
  summary: string;
  expires_at: string;
}

export interface ApprovalState {
  pending: PendingApproval[];
  can_decide: boolean;
  on_timeout?: string;
}

export async function fetchApprovals(runName?: string | null): Promise<ApprovalState> {
  return await getJson("/api/approvals" + runQuery(runName)) as ApprovalState;
}

export async function decideApproval(approvalId: string, approved: boolean, runName?: string | null) {
  return postJson("/api/approvals/decide", { approval_id: approvalId, approved, run: runName });
}

/**
 * One MCP connection's non-secret status, as persisted to run.json by the
 * engine under `mcp_connection_status` and surfaced verbatim by GET /api/run.
 * Only name / provider / tool_count / dead ride here; never config, url, or
 * token. `dead` means the connection's live session gave up reconnecting.
 */
export interface McpConnectionStatus {
  name: string;
  provider: string | null;
  toolCount: number;
  dead: boolean;
}

/**
 * Read the MCP connection roster out of a raw run record. Tolerates the field
 * being absent (older runs, or a run with no MCP) and any malformed entry,
 * yielding an empty list rather than throwing.
 */
export function parseMcpConnectionStatus(raw: Record<string, unknown>): McpConnectionStatus[] {
  const list = raw?.mcp_connection_status;
  if (!Array.isArray(list)) return [];
  return list.flatMap((entry) => {
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) return [];
    const record = entry as Record<string, unknown>;
    const name = typeof record.name === "string" ? record.name.trim() : "";
    if (!name) return [];
    const provider = typeof record.provider === "string" && record.provider.trim() ? record.provider.trim() : null;
    const toolCount = typeof record.tool_count === "number" ? record.tool_count : 0;
    const dead = record.dead === true;
    return [{ name, provider, toolCount, dead }];
  });
}

export interface LoadedRun {
  summary: ParsedRunSummary;
  /** Whole raw run record (for llm_usage, targets_info details, etc.). */
  raw: Record<string, unknown>;
  finished: boolean;
  findings: FindingsPage;
  agentCount: number;
  reportMarkdown: string | null;
}

async function getJson(path: string): Promise<unknown> {
  const res = await fetch(path, { cache: "no-store", headers: viewerHeaders() });
  if (!res.ok) throw new Error(`${path} responded ${res.status}`);
  return res.json();
}

/** Build a ``?run=<name>`` suffix for run-scoped data endpoints. */
function runQuery(runName?: string | null): string {
  return runName ? `?run=${encodeURIComponent(runName)}` : "";
}

export interface FindingsPage {
  total: number;
  counts: RunSeverityCounts;
  page: number;
  pageSize: number;
  items: Pick<Vulnerability, "id" | "severity" | "title" | "target">[];
  detail: Vulnerability | null;
}

// Keep a single response per resource, in memory only. A run switch discards
// the whole loader, including any historical data and its validators.
function conditional<Input, T>(decode: (value: Input) => T) {
  let last: { path: string; tag: string | null; value: T } | undefined;
  return async (path: string, signal: AbortSignal): Promise<T> => {
    const cached = last?.path === path ? last : undefined;
    const res = await fetch(path, {
      cache: "no-store",
      signal,
      headers: { ...viewerHeaders(), ...(cached?.tag ? { "If-None-Match": cached.tag } : {}) },
    });
    if (res.status === 304 && cached) return cached.value;
    if (!res.ok) throw new Error(`Could not load ${path.split("?")[0]} (HTTP ${res.status}).`);
    const value = decode(await res.json());
    signal.throwIfAborted();
    last = { path, tag: res.headers.get("ETag"), value };
    return value;
  };
}

export function createTranscriptLoader(runName: string | null) {
  const load = conditional((value: Transcript) => value);
  return (signal: AbortSignal) => load("/api/transcript" + runQuery(runName), signal);
}

export function createRunLoader(runName: string | null) {
  const query = runQuery(runName);
  const suffix = query ? query + "&" : "?";
  const summary = conditional((raw: Record<string, unknown>) => ({
    summary: parseRunJson(JSON.stringify(raw)), raw, finished: raw.finished === true,
  }));
  const report = conditional((value: { markdown?: string }) => value.markdown ?? null);
  let runId: string | null = null;
  const findings = conditional((value: Omit<FindingsPage, "detail"> & {
    detail: Record<string, unknown> | null;
  }): FindingsPage => ({
    ...value,
    detail: value.detail ? parseOneVulnerability(value.detail, 0, runId) : null,
  }));
  let previous: LoadedRun | undefined;
  return async (page: number, selected: string | null, showAgents: boolean, signal: AbortSignal) => {
    const meta = await summary("/api/run" + suffix + "viewer=1", signal);
    runId = meta.summary.runId;
    const params = new URLSearchParams({ page: String(page) });
    if (selected) params.set("selected", selected);
    const [data, markdown] = await Promise.all([
      findings("/api/findings" + suffix + params, signal),
      page === 0 && !showAgents ? report("/api/report" + query, signal) : null,
    ]);
    signal.throwIfAborted();
    if (previous && previous.raw === meta.raw && previous.findings === data &&
        previous.reportMarkdown === markdown) return previous;
    previous = {
      ...meta, findings: data, reportMarkdown: markdown,
      agentCount: Number(meta.raw.viewer_agent_count ?? 0),
    };
    return previous;
  };
}

// ---------------------------------------------------------------------------
// Run history + email auth + report send
//
// These endpoints back the "Your runs" sidebar section. Auth and report-send
// responses carry a meaningful JSON body on non-2xx statuses (an ``error``
// code), so they read the body regardless of status rather than throwing.
// ---------------------------------------------------------------------------

export interface RunSeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface RunListEntry {
  name: string;
  target: string | null;
  scan_mode: string | null;
  status: string | null;
  start_time: string | null;
  end_time: string | null;
  finished: boolean;
  severity_counts: RunSeverityCounts;
}

export interface RunsPayload {
  locked: boolean;
  count: number;
  runs: RunListEntry[];
}

export interface AuthStatus {
  verified: boolean;
  email: string | null;
}

export type OtpStartResult = { ok: true } | { ok: false; error: string };
export type OtpVerifyResult =
  | { verified: true; email: string }
  | { verified: false; error: string };
export type SendReportResult =
  | { ok: true; password: string; filename: string }
  | { ok: false; error: string };

async function postJson(
  path: string,
  body: Record<string, unknown>
): Promise<{ ok: boolean; status: number; data: Record<string, unknown> }> {
  const res = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    cache: "no-store",
  });
  let data: Record<string, unknown> = {};
  try {
    const parsed = await res.json();
    if (parsed && typeof parsed === "object") data = parsed as Record<string, unknown>;
  } catch {
    /* empty or non-JSON body */
  }
  return { ok: res.ok, status: res.status, data };
}

export async function fetchRuns(): Promise<RunsPayload> {
  const obj = (await getJson("/api/runs")) as Partial<RunsPayload>;
  return {
    locked: obj?.locked ?? true,
    count: typeof obj?.count === "number" ? obj.count : 0,
    runs: Array.isArray(obj?.runs) ? (obj.runs as RunListEntry[]) : [],
  };
}

export interface Capabilities {
  can_steer: boolean;
}

export type SteerResult = { ok: true } | { ok: false; error: string };

/** GET /api/capabilities. can_steer is true only inside a live in-TUI scan. */
export async function fetchCapabilities(): Promise<Capabilities> {
  const obj = (await getJson("/api/capabilities")) as Partial<Capabilities>;
  return { can_steer: obj?.can_steer === true };
}

/** POST /api/agents/steer. Sends a steering instruction to a running agent. */
export async function steerAgent(agentId: string, message: string): Promise<SteerResult> {
  const { ok, data } = await postJson("/api/agents/steer", {
    agent_id: agentId,
    message,
  });
  if (ok && data.ok === true) return { ok: true };
  return { ok: false, error: String(data.error ?? "unavailable") };
}

export type SubmitFeedbackResult = { ok: true } | { ok: false; error: string };

/**
 * POST /api/feedback. Sends a feedback message plus a work email (no
 * verification) to the local server, which relays it to Strix.
 */
export async function submitFeedback(
  message: string,
  email: string
): Promise<SubmitFeedbackResult> {
  const { ok, data } = await postJson("/api/feedback", { message, email });
  if (ok && data.ok === true) return { ok: true };
  return { ok: false, error: String(data.error ?? "unavailable") };
}

export async function fetchAuthStatus(): Promise<AuthStatus> {
  const obj = (await getJson("/api/auth/status")) as Partial<AuthStatus>;
  return { verified: obj?.verified === true, email: obj?.email ?? null };
}

export async function otpStart(email: string): Promise<OtpStartResult> {
  const { ok, data } = await postJson("/api/auth/otp/start", { email });
  if (ok && data.ok === true) return { ok: true };
  return { ok: false, error: String(data.error ?? "unavailable") };
}

export async function otpVerify(email: string, code: string): Promise<OtpVerifyResult> {
  const { ok, data } = await postJson("/api/auth/otp/verify", { email, code });
  if (ok && data.verified === true) {
    return { verified: true, email: String(data.email ?? email) };
  }
  return { verified: false, error: String(data.error ?? "invalid_code") };
}

export async function forgetAuth(): Promise<void> {
  await postJson("/api/auth/forget", {});
}

export async function sendReport(runName?: string | null): Promise<SendReportResult> {
  const { ok, data } = await postJson("/api/report/send", runName ? { run: runName } : {});
  if (ok && data.ok === true) {
    return {
      ok: true,
      password: String(data.password ?? ""),
      filename: String(data.filename ?? "strix-report.pdf"),
    };
  }
  return { ok: false, error: String(data.error ?? "unavailable") };
}
