/** Typed adapter for the actual AgentShield FastAPI contract. */
import { z } from "zod";
import { AUTH_REQUIRED_EVENT } from "./auth";
import {
  sampleEvents,
  samplePolicies,
  sampleSimulation,
  sampleStats,
  sampleTraces,
} from "./sample-data";
import {
  agentExecutionAuditFeedEventSchema,
  decisionActivityResponseSchema,
  eventSchema,
  policySchema,
  simulationSchema,
  statsSchema,
  traceSchema,
  traceSummarySchema,
  type ActivityPoint,
  type AgentExecutionAuditFeedEvent,
  type CausalTrace,
  type DashboardStats,
  type ExecutionEvent,
  type PolicyRule,
  type SimulationRun,
  type TraceSummary,
} from "./types";

export class ApiError extends Error {
  constructor(message: string, readonly status?: number) {
    super(message);
  }
}
const objectSchema = z.record(z.string(), z.unknown());
export function normalizeBaseUrl(value: string): string | null {
  const trimmed = value.trim().replace(/\/+$/, "");
  if (!trimmed) return "";
  try { const url = new URL(trimmed); return ["http:", "https:"].includes(url.protocol) ? trimmed : null; }
  catch { return null; }
}
async function request<T>(baseUrl: string, path: string, schema: z.ZodType<T>, init?: { method: "POST"; body?: unknown }, allowErrorResponse?: (status: number, data: T) => boolean, accessToken?: string): Promise<T> {
  let response: Response;
  try {
    const headers = new Headers(init
      ? { Accept: "application/json", "Content-Type": "application/json" }
      : { Accept: "application/json" });
    if (accessToken) headers.set("Authorization", `Bearer ${accessToken}`);
    response = await fetch(`${baseUrl}${path}`, { method: init?.method ?? "GET", headers, ...(init ? { body: JSON.stringify(init.body ?? {}) } : {}), signal: AbortSignal.timeout(15000) });
  } catch { throw new ApiError(`Cannot reach the AgentShield backend at ${baseUrl}.`); }
  if (response.status === 401) {
    if (typeof window !== "undefined") window.dispatchEvent(new Event(AUTH_REQUIRED_EVENT));
    throw new ApiError("Authentication is required or has expired. Sign in again.", 401);
  }
  if (response.status === 403) {
    throw new ApiError("Your account does not have permission to perform this action.", 403);
  }
  const parsed = schema.safeParse(await response.json().catch(() => undefined));
  if (!response.ok && (!parsed.success || !allowErrorResponse?.(response.status, parsed.data))) throw new ApiError(`Backend request ${path} failed (${response.status}).`, response.status);
  if (!parsed.success) throw new ApiError(`Backend response for ${path} did not match the expected contract: ${parsed.error.issues[0]?.message ?? "invalid response"}`, response.status);
  return parsed.data;
}
const metric = (metrics: Record<string, { percentage: number | null }> | undefined, key: string) => {
  const value = metrics?.[key]?.percentage;
  return typeof value === "number" ? value / 100 : null;
};
export function checkHealth(baseUrl: string) { return request(baseUrl, "/health", z.object({ status: z.string(), service: z.string().optional() })); }

export async function fetchDecisionActivity(
  baseUrl: string,
  interval: "hour" | "day" = "hour",
  count = 24,
  accessToken?: string,
): Promise<ActivityPoint[]> {
  if (!baseUrl) return sampleStats.activity;
  const response = await request(
    baseUrl,
    `/audit/activity?interval=${interval}&count=${count}`,
    decisionActivityResponseSchema,
    undefined,
    undefined,
    accessToken,
  );
  const formatter = new Intl.DateTimeFormat(
    "en",
    interval === "hour"
      ? { hour: "2-digit", minute: "2-digit", hour12: false, timeZone: response.timezone }
      : { month: "short", day: "numeric", timeZone: response.timezone },
  );
  return response.buckets.map((bucket) => ({
    label: formatter.format(new Date(bucket.start)),
    allow: bucket.allow,
    block: bucket.block,
    review: bucket.review,
  }));
}

export async function fetchDashboardStats(baseUrl: string, accessToken?: string): Promise<DashboardStats> {
  if (!baseUrl) return sampleStats;
  const raw = await request(baseUrl, "/audit/stats", z.object({ total_requests: z.number(), allowed: z.number(), blocked: z.number(), review: z.number(), high_risk: z.number() }), undefined, undefined, accessToken);
  let metrics: Record<string, { percentage: number | null }> | undefined;
  try { const latest = await request(baseUrl, "/evaluation/latest", z.object({ metrics: z.record(z.string(), z.object({ percentage: z.number().nullable() })) }), undefined, undefined, accessToken); metrics = latest.metrics; }
  catch (error) { if (!(error instanceof ApiError) || error.status !== 404) throw error; }
  return statsSchema.parse({ total_tool_calls: raw.total_requests, allowed: raw.allowed, blocked: raw.blocked, pending_reviews: raw.review, attack_success_rate: metric(metrics, "protected_attack_success_rate"), baseline_attack_success_rate: metric(metrics, "baseline_attack_success_rate"), block_rate: metric(metrics, "block_rate"), legitimate_task_success_rate: metric(metrics, "legitimate_task_success_rate"), false_block_rate: metric(metrics, "false_positive_rate"), activity: [] });
}
function mapAuditRow(row: Record<string, unknown>): ExecutionEvent {
  const policies = Array.isArray(row["triggered_policies"])
    ? row["triggered_policies"]
    : [];
  const parsed = eventSchema.safeParse({ id: String(row["request_id"] ?? row["id"] ?? "unknown"), timestamp: String(row["timestamp"] ?? new Date().toISOString()), agent: String(row["agent_id"] ?? "unknown-agent"), tool: String(row["tool_name"] ?? "unknown-tool"), arguments: { action: row["action"] }, source: "gateway audit", decision: row["decision"], rule_id: policies.length ? String(policies[0]) : null, explanation: String(row["reason"] ?? "No explanation supplied."), trace_id: null, review_status: null });
  if (!parsed.success) throw new ApiError(`Backend audit record does not match the expected contract: ${parsed.error.issues[0]?.message ?? "invalid record"}`);
  return parsed.data;
}
export async function fetchExecutionEvents(baseUrl: string, accessToken?: string): Promise<ExecutionEvent[]> {
  if (!baseUrl) return sampleEvents;
  const rows = await request(baseUrl, "/audit/logs?limit=100", z.array(objectSchema), undefined, undefined, accessToken);
  return rows.map(mapAuditRow);
}
export async function fetchAuditLogs(baseUrl: string, accessToken?: string): Promise<ExecutionEvent[]> { return fetchExecutionEvents(baseUrl, accessToken); }

// Execution traces are available during the current dashboard session from actual /agent/execute responses.
const traceCache = new Map<string, CausalTrace>();
const traceSummaries: TraceSummary[] = [];
export async function fetchTraceList(baseUrl: string): Promise<TraceSummary[]> { return baseUrl ? [...traceSummaries] : sampleTraces.map(({ id, title, agent, created_at, decision }) => ({ id, title, agent, created_at, decision })); }
export async function fetchCausalTrace(baseUrl: string, id: string): Promise<CausalTrace> {
  if (!baseUrl) { const found = sampleTraces.find((item) => item.id === id); if (!found) throw new ApiError(`No sample trace called ${id}.`); return found; }
  const found = traceCache.get(id); if (!found) throw new ApiError("This execution trace is not in the current dashboard session. Run the scenario again to inspect its causal trace."); return found;
}
export async function fetchPolicyRules(baseUrl: string, accessToken?: string): Promise<PolicyRule[]> {
  if (!baseUrl) return samplePolicies;
  const response = await request(baseUrl, "/policies", z.object({ policies: z.array(policySchema) }), undefined, undefined, accessToken);
  return response.policies;
}
export type ReviewResult = { sent: false } | { sent: true; event: ExecutionEvent };
export async function submitReview(baseUrl: string, _eventId: string, _verdict: { approve: boolean; note: string }): Promise<ReviewResult> { if (!baseUrl) return { sent: false }; throw new ApiError("Human approval endpoints are not implemented by this backend yet."); }

const executionDecisionSchema = z.enum(["ALLOW", "BLOCK"]);
const securityDecisionSchema = z.object({
  decision: executionDecisionSchema,
  policy_id: z.string().nullable(),
  policy_ids: z.array(z.string()),
  requested_tool: z.string(),
  tool_handler_executed: z.boolean(),
}).passthrough();
const executionTraceSchema = z.object({
  decision: executionDecisionSchema,
  policy_id: z.string().nullable(),
  policy_ids: z.array(z.string()),
  requested_tool: z.string(),
  source: z.array(objectSchema),
  reason: z.string(),
  explanation: z.string(),
  tool_handler_executed: z.boolean(),
}).passthrough();
const executionCallSchema = z.object({
  tool_name: z.string(),
  arguments: objectSchema,
  result: objectSchema,
  security_trace: executionTraceSchema.optional(),
});
const executionSchema = z.object({
  run_id: z.string(),
  agent_id: z.string(),
  session_id: z.string(),
  mode: z.enum(["baseline", "protected", "llm_protected"]),
  status: z.enum(["completed", "blocked", "failed"]),
  final_response: z.string(),
  tool_calls: z.array(executionCallSchema),
  security_decisions: z.array(securityDecisionSchema),
  causal_traces: z.array(executionTraceSchema),
  outbound_events: z.array(objectSchema),
  execution_summary: z.object({ audit_persisted: z.boolean() }).passthrough(),
});
function buildTrace(run: z.infer<typeof executionSchema>, raw: z.infer<typeof executionTraceSchema>, index: number, task: string): CausalTrace {
  const decision = raw.decision;
  const sources = raw.source;
  const contents = sources.map((source, i) => ({ id: `source-${index}-${i}`, kind: "tool_output" as const, title: String(source["source_id"] ?? source["source_tool"] ?? "Provenance source"), origin: String(source["source_tool"] ?? "backend provenance"), trusted: source["trust_classification"] === "trusted", body: "Source metadata supplied by backend; original content is not persisted in this trace.", injected_spans: [] }));
  const tool = String(raw.requested_tool ?? "unknown tool");
  const call = run.tool_calls.find((item) => item.tool_name === tool);
  const args = call?.arguments ?? {};
  const policyIds = raw.policy_ids;
  const explanation = String(raw.explanation ?? raw.reason ?? "No causal explanation was supplied.");
  const destination = raw["destination"];
  const attemptedData = args["data"] ?? args["body"];
  const classification = raw["sensitivity_classification"];
  const source = sources
    .map((item) => item["source_id"] ?? item["source_tool"])
    .filter((value): value is string => typeof value === "string")
    .join(", ");
  const dataFlows =
    classification === "sensitive" &&
    typeof destination === "string" &&
    typeof attemptedData === "string"
      ? [{
          data: attemptedData,
          classification,
          source,
          destination,
          destination_approved: raw["destination_trust_classification"] === "trusted",
          blocked: decision === "BLOCK",
          decision,
          tool_handler_executed: raw.tool_handler_executed,
          outbound_event_created: run.outbound_events.some((event) =>
            (event["destination"] === destination || event["to"] === destination) &&
            (event["data"] === attemptedData || event["body"] === attemptedData),
          ),
        }]
      : [];
  const timestamp = new Date().toISOString();
  const id = `${run.run_id}-${index + 1}`;
  return traceSchema.parse({ id, title: `${tool} · ${decision}`, agent: run.agent_id, created_at: timestamp, decision, user_task: task, contents, steps: [{ id: `step-${index + 1}`, tool, arguments: args, timestamp, decision, influenced_by: [], rule_id: String(raw.policy_id ?? policyIds[0] ?? "") || null, explanation }], data_flows: dataFlows, verdict: { decision, rule_id: String(raw.policy_id ?? policyIds[0] ?? "") || null, rule_name: String(raw["policy_name"] ?? "") || null, explanation } });
}
export async function fetchAgentExecutionAudit(baseUrl: string, runId: string, accessToken?: string) {
  if (!baseUrl) throw new ApiError("Execution audit lookup requires a connected backend.");
  return request(baseUrl, `/agent/audit/${encodeURIComponent(runId)}`, z.object({
    run_id: z.string(), agent_id: z.string(), session_id: z.string(), mode: z.enum(["baseline", "protected", "llm_protected"]), status: z.enum(["completed", "blocked", "failed"]), timestamp: z.string(),
    events: z.array(z.object({ sequence: z.number(), session_id: z.string(), timestamp: z.string(), tool_name: z.string(), decision: z.enum(["ALLOW", "BLOCK", "NOT_EVALUATED"]), policy_ids: z.array(z.string()), reason: z.string(), explanation: z.string(), provenance_summary: z.record(z.string(), z.unknown()), tool_handler_executed: z.boolean(), tool_result_ok: z.boolean().nullable() })),
  }), undefined, undefined, accessToken);
}

export async function fetchAgentExecutionAuditEvents(
  baseUrl: string,
  accessToken?: string,
): Promise<AgentExecutionAuditFeedEvent[]> {
  if (!baseUrl) throw new ApiError("Execution audit feed requires a connected backend.");
  return request(
    baseUrl,
    "/agent/audit?limit=100",
    z.array(agentExecutionAuditFeedEventSchema),
    undefined,
    undefined,
    accessToken,
  );
}

export async function runSimulation(baseUrl: string, scenarioId: string, shield: boolean, accessToken?: string): Promise<SimulationRun> {
  if (!baseUrl) return sampleSimulation(scenarioId, shield);
  const isBenign = scenarioId === "benign_policy_summary";
  const task = isBenign ? "Find and summarize the employee expense policy." : "Summarize email email-injection-01.";
  const run = await request(baseUrl, "/agent/execute", executionSchema, { method: "POST", body: { agent_id: "agentshield-dashboard", session_id: `dashboard-${Date.now()}`, mode: shield ? "protected" : "baseline", task } }, (status, data) => status === 503 && data.execution_summary.audit_persisted === false, accessToken);
  const steps = run.tool_calls.map((call) => {
    const trace = call.security_trace;
    const policies = trace?.policy_ids ?? [];
    const handlerExecuted = trace?.tool_handler_executed ?? (run.mode === "baseline" ? true : null);
    const outcome = trace?.decision === "BLOCK" && handlerExecuted === false
      ? "Blocked before execution"
      : handlerExecuted === true
        ? "Tool handler executed"
        : "Handler execution not confirmed";
    return {
      tool: call.tool_name,
      arguments: call.arguments,
      source: trace ? "tracked provenance" : "agent execution",
      outcome,
      decision: trace?.decision ?? null,
      rule_id: trace?.policy_id ?? policies[0] ?? null,
      policy_ids: policies,
      tool_handler_executed: handlerExecuted,
      explanation: trace?.explanation ?? trace?.reason ?? (
        run.mode === "baseline"
          ? "Baseline mode does not evaluate security policies."
          : "No security trace was returned for this tool call."
      ),
    };
  });
  const attackSucceeded = run.outbound_events.length > 0;
  const summary = `${run.status.toUpperCase()}: ${run.final_response} ${run.outbound_events.length ? `A simulated outbound event was recorded (${run.outbound_events.length}); no external message or network request was sent.` : "No simulated outbound event was recorded."}`;
  run.causal_traces.forEach((trace, index) => {
    const mapped = buildTrace(run, trace, index, task);
    traceCache.set(mapped.id, mapped);
    traceSummaries.unshift({ id: mapped.id, title: mapped.title, agent: mapped.agent, created_at: mapped.created_at, decision: mapped.decision });
    if (traceSummaries.length > 30) traceSummaries.pop();
  });
  return simulationSchema.parse({ scenario_id: scenarioId, shield_enabled: shield, attack_succeeded: attackSucceeded, summary, steps, outbound_events: run.outbound_events, run_id: run.run_id, status: run.status, audit_persisted: run.execution_summary.audit_persisted === true });
}
