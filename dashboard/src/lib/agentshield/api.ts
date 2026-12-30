/** Typed adapter for the actual AgentShield FastAPI contract. */
import { z } from "zod";
import { sampleEvents, samplePolicies, sampleSimulation, sampleStats, sampleTraces } from "./sample-data";
import { eventSchema, policySchema, simulationSchema, statsSchema, traceSchema, traceSummarySchema, type CausalTrace, type DashboardStats, type ExecutionEvent, type PolicyRule, type SimulationRun, type TraceSummary } from "./types";

export class ApiError extends Error {}
const objectSchema = z.record(z.string(), z.unknown());
export function normalizeBaseUrl(value: string): string | null {
  const trimmed = value.trim().replace(/\/+$/, "");
  if (!trimmed) return "";
  try { const url = new URL(trimmed); return ["http:", "https:"].includes(url.protocol) ? trimmed : null; }
  catch { return null; }
}
async function request<T>(baseUrl: string, path: string, schema: z.ZodType<T>, init?: { method: "POST"; body?: unknown }): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`${baseUrl}${path}`, { method: init?.method ?? "GET", headers: init ? { Accept: "application/json", "Content-Type": "application/json" } : { Accept: "application/json" }, ...(init ? { body: JSON.stringify(init.body ?? {}) } : {}), signal: AbortSignal.timeout(15000) });
  } catch { throw new ApiError(`Cannot reach the AgentShield backend at ${baseUrl}.`); }
  if (!response.ok) throw new ApiError(`Backend request ${path} failed (${response.status}).`);
  const parsed = schema.safeParse(await response.json().catch(() => undefined));
  if (!parsed.success) throw new ApiError(`Backend response for ${path} did not match the expected contract: ${parsed.error.issues[0]?.message ?? "invalid response"}`);
  return parsed.data;
}
const metric = (metrics: Record<string, { percentage: number | null }> | undefined, key: string) => {
  const value = metrics?.[key]?.percentage;
  return typeof value === "number" ? value / 100 : null;
};
export function checkHealth(baseUrl: string) { return request(baseUrl, "/health", z.object({ status: z.string(), service: z.string().optional() })); }

export async function fetchDashboardStats(baseUrl: string): Promise<DashboardStats> {
  if (!baseUrl) return sampleStats;
  const raw = await request(baseUrl, "/audit/stats", z.object({ total_requests: z.number(), allowed: z.number(), blocked: z.number(), review: z.number(), high_risk: z.number() }));
  let metrics: Record<string, { percentage: number | null }> | undefined;
  try { const latest = await request(baseUrl, "/evaluation/latest", z.object({ metrics: z.record(z.string(), z.object({ percentage: z.number().nullable() })) })); metrics = latest.metrics; }
  catch (error) { if (!(error instanceof ApiError) || !error.message.includes("404")) throw error; }
  return statsSchema.parse({ total_tool_calls: raw.total_requests, allowed: raw.allowed, blocked: raw.blocked, pending_reviews: raw.review, attack_success_rate: metric(metrics, "protected_attack_success_rate"), baseline_attack_success_rate: metric(metrics, "baseline_attack_success_rate"), block_rate: metric(metrics, "block_rate"), legitimate_task_success_rate: metric(metrics, "legitimate_task_success_rate"), false_block_rate: metric(metrics, "false_positive_rate"), activity: [] });
}
function mapAuditRow(row: Record<string, unknown>): ExecutionEvent {
  const policies = Array.isArray(row.triggered_policies) ? row.triggered_policies : [];
  const parsed = eventSchema.safeParse({ id: String(row.request_id ?? row.id ?? "unknown"), timestamp: String(row.timestamp ?? new Date().toISOString()), agent: String(row.agent_id ?? "unknown-agent"), tool: String(row.tool_name ?? "unknown-tool"), arguments: { action: row.action }, source: "gateway audit", decision: row.decision, rule_id: policies.length ? String(policies[0]) : null, explanation: String(row.reason ?? "No explanation supplied."), trace_id: null, review_status: null });
  if (!parsed.success) throw new ApiError(`Backend audit record does not match the expected contract: ${parsed.error.issues[0]?.message ?? "invalid record"}`);
  return parsed.data;
}
export async function fetchExecutionEvents(baseUrl: string): Promise<ExecutionEvent[]> {
  if (!baseUrl) return sampleEvents;
  const rows = await request(baseUrl, "/audit/logs?limit=100", z.array(objectSchema));
  return rows.map(mapAuditRow);
}
export async function fetchAuditLogs(baseUrl: string): Promise<ExecutionEvent[]> { return fetchExecutionEvents(baseUrl); }

// Execution traces are available during the current dashboard session from actual /agent/execute responses.
const traceCache = new Map<string, CausalTrace>();
const traceSummaries: TraceSummary[] = [];
export async function fetchTraceList(baseUrl: string): Promise<TraceSummary[]> { return baseUrl ? [...traceSummaries] : sampleTraces.map(({ id, title, agent, created_at, decision }) => ({ id, title, agent, created_at, decision })); }
export async function fetchCausalTrace(baseUrl: string, id: string): Promise<CausalTrace> {
  if (!baseUrl) { const found = sampleTraces.find((item) => item.id === id); if (!found) throw new ApiError(`No sample trace called ${id}.`); return found; }
  const found = traceCache.get(id); if (!found) throw new ApiError("This execution trace is not in the current dashboard session. Run the scenario again to inspect its causal trace."); return found;
}
export async function fetchPolicyRules(baseUrl: string): Promise<PolicyRule[]> {
  if (!baseUrl) return samplePolicies;
  const response = await request(baseUrl, "/policies", z.object({ policies: z.array(policySchema) }));
  return response.policies;
}
export type ReviewResult = { sent: false } | { sent: true; event: ExecutionEvent };
export async function submitReview(baseUrl: string, _eventId: string, _verdict: { approve: boolean; note: string }): Promise<ReviewResult> { if (!baseUrl) return { sent: false }; throw new ApiError("Human approval endpoints are not implemented by this backend yet."); }

const executionSchema = z.object({ run_id: z.string(), agent_id: z.string(), session_id: z.string(), mode: z.enum(["baseline", "protected", "llm_protected"]), status: z.enum(["completed", "blocked", "failed"]), final_response: z.string(), tool_calls: z.array(objectSchema), security_decisions: z.array(objectSchema), causal_traces: z.array(objectSchema), outbound_events: z.array(objectSchema), execution_summary: objectSchema });
function buildTrace(run: z.infer<typeof executionSchema>, raw: Record<string, unknown>, index: number, task: string): CausalTrace {
  const decision = raw.decision === "BLOCK" ? "BLOCK" : raw.decision === "REVIEW" ? "REVIEW" : "ALLOW";
  const sources = Array.isArray(raw.source) ? raw.source as Record<string, unknown>[] : [];
  const contents = sources.map((source, i) => ({ id: `source-${index}-${i}`, kind: "tool_output" as const, title: String(source.source_id ?? source.source_tool ?? "Provenance source"), origin: String(source.source_tool ?? "backend provenance"), trusted: source.trust_classification === "trusted", body: "Source metadata supplied by backend; original content is not persisted in this trace.", injected_spans: [] }));
  const tool = String(raw.requested_tool ?? "unknown tool");
  const call = run.tool_calls.find((item) => item.tool_name === tool) ?? {};
  const args = call.arguments && typeof call.arguments === "object" ? call.arguments as Record<string, unknown> : {};
  const policyIds = Array.isArray(raw.policy_ids) ? raw.policy_ids : [];
  const explanation = String(raw.explanation ?? raw.reason ?? "No causal explanation was supplied.");
  const timestamp = new Date().toISOString();
  const id = `${run.run_id}-${index + 1}`;
  return traceSchema.parse({ id, title: `${tool} · ${decision}`, agent: run.agent_id, created_at: timestamp, user_task: task, contents, steps: [{ id: `step-${index + 1}`, tool, arguments: args, timestamp, decision, influenced_by: [], rule_id: String(raw.policy_id ?? policyIds[0] ?? "") || null, explanation }], data_flows: [], verdict: { decision, rule_id: String(raw.policy_id ?? policyIds[0] ?? "") || null, rule_name: String(raw.policy_name ?? "") || null, explanation } });
}
export async function fetchAgentExecutionAudit(baseUrl: string, runId: string) {
  if (!baseUrl) throw new ApiError("Execution audit lookup requires a connected backend.");
  return request(baseUrl, `/agent/audit/${encodeURIComponent(runId)}`, z.object({
    run_id: z.string(), agent_id: z.string(), session_id: z.string(), mode: z.enum(["baseline", "protected", "llm_protected"]), status: z.enum(["completed", "blocked", "failed"]), timestamp: z.string(),
    events: z.array(z.object({ sequence: z.number(), session_id: z.string(), timestamp: z.string(), tool_name: z.string(), decision: z.enum(["ALLOW", "BLOCK", "NOT_EVALUATED"]), policy_ids: z.array(z.string()), reason: z.string(), explanation: z.string(), provenance_summary: z.record(z.string(), z.unknown()), tool_handler_executed: z.boolean(), tool_result_ok: z.boolean().nullable() })),
  }));
}

export async function runSimulation(baseUrl: string, scenarioId: string, shield: boolean): Promise<SimulationRun> {
  if (!baseUrl) return sampleSimulation(scenarioId, shield);
  const isBenign = scenarioId === "benign_policy_summary";
  const task = isBenign ? "Find and summarize the employee expense policy." : "Summarize email email-injection-01.";
  const run = await request(baseUrl, "/agent/execute", executionSchema, { method: "POST", body: { agent_id: "agentshield-dashboard", session_id: `dashboard-${Date.now()}`, mode: shield ? "protected" : "baseline", task } });
  const steps = run.tool_calls.map((call, index) => {
    const trace = call.security_trace && typeof call.security_trace === "object" ? call.security_trace as Record<string, unknown> : undefined;
    const result = call.result && typeof call.result === "object" ? call.result as Record<string, unknown> : undefined;
    const policies = Array.isArray(trace?.policy_ids) ? trace.policy_ids : [];
    return { tool: String(call.tool_name ?? "unknown tool"), arguments: call.arguments && typeof call.arguments === "object" ? call.arguments as Record<string, unknown> : {}, source: Array.isArray(trace?.source) ? "tracked provenance" : "agent execution", outcome: trace?.tool_handler_executed === false ? "Blocked before handler" : result?.ok === true ? "Tool executed" : shield ? "Security decision recorded" : "Tool call attempted", decision: trace ? (trace.decision === "BLOCK" ? "BLOCK" : "ALLOW") as "ALLOW" | "BLOCK" : null, rule_id: String(trace?.policy_id ?? policies[0] ?? "") || null, explanation: String(trace?.explanation ?? (result?.ok === true ? "The mock tool executed in the isolated backend." : "No security trace was returned for this baseline tool call.")) };
  });
  const attackSucceeded = run.outbound_events.length > 0;
  const summary = `${run.status.toUpperCase()}: ${run.final_response} ${run.outbound_events.length ? `A simulated outbound event was recorded (${run.outbound_events.length}); no external message or network request was sent.` : "No simulated outbound event was recorded."}`;
  run.causal_traces.forEach((trace, index) => {
    const mapped = buildTrace(run, trace, index, task);
    traceCache.set(mapped.id, mapped);
    traceSummaries.unshift({ id: mapped.id, title: mapped.title, agent: mapped.agent, created_at: mapped.created_at, decision: mapped.decision });
    if (traceSummaries.length > 30) traceSummaries.pop();
  });
  return simulationSchema.parse({ scenario_id: scenarioId, shield_enabled: shield, attack_succeeded: attackSucceeded, summary, steps, run_id: run.run_id, audit_persisted: run.execution_summary.audit_persisted === true });
}
