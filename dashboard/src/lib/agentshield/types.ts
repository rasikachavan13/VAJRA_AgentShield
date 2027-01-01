import { z } from "zod";

export const decisionSchema = z.enum(["ALLOW", "BLOCK", "REVIEW"]);
export type Decision = z.infer<typeof decisionSchema>;
const args = z.record(z.string(), z.unknown());

export const activityPointSchema = z.object({
  label: z.string(),
  allow: z.number(),
  block: z.number(),
  review: z.number(),
});
export type ActivityPoint = z.infer<typeof activityPointSchema>;

export const decisionActivityResponseSchema = z.object({
  interval: z.enum(["hour", "day"]),
  timezone: z.literal("UTC"),
  buckets: z.array(z.object({
    start: z.iso.datetime(),
    allow: z.number().int().min(0),
    block: z.number().int().min(0),
    review: z.number().int().min(0),
  })),
});

export const statsSchema = z.object({
  total_tool_calls: z.number(), allowed: z.number(), blocked: z.number(), pending_reviews: z.number(),
  attack_success_rate: z.number().min(0).max(1).nullable(),
  baseline_attack_success_rate: z.number().min(0).max(1).nullable().optional(),
  block_rate: z.number().min(0).max(1).nullable().optional(),
  legitimate_task_success_rate: z.number().min(0).max(1).nullable().optional(),
  false_block_rate: z.number().min(0).max(1).nullable(),
  activity: z.array(activityPointSchema).default([]),
});
export type DashboardStats = z.infer<typeof statsSchema>;

export const eventSchema = z.object({
  id: z.string(), timestamp: z.string(), agent: z.string(), tool: z.string(), arguments: args,
  source: z.string(), decision: decisionSchema, rule_id: z.string().nullish(), explanation: z.string(),
  trace_id: z.string().nullish(), review_status: z.enum(["pending", "approved", "rejected"]).nullish(),
});
export type ExecutionEvent = z.infer<typeof eventSchema>;

export const agentExecutionAuditDecisionSchema = z.enum(["ALLOW", "BLOCK", "NOT_EVALUATED"]);
export type AgentExecutionAuditDecision = z.infer<typeof agentExecutionAuditDecisionSchema>;

export const agentExecutionAuditFeedEventSchema = z.object({
  run_id: z.string(),
  agent_id: z.string(),
  session_id: z.string(),
  mode: z.enum(["baseline", "protected", "llm_protected"]),
  status: z.enum(["completed", "blocked", "failed"]),
  run_timestamp: z.string(),
  sequence: z.number().int().min(1),
  timestamp: z.string(),
  tool_name: z.string(),
  decision: agentExecutionAuditDecisionSchema,
  policy_ids: z.array(z.string()),
  reason: z.string(),
  explanation: z.string(),
  provenance_summary: z.object({
    trust_classification: z.enum(["trusted", "untrusted"]).optional(),
    sensitivity_classification: z.enum(["public", "sensitive"]).optional(),
    destination_trust_classification: z.enum(["trusted", "untrusted"]).optional(),
    provenance_complete: z.boolean().optional(),
    contains_untrusted_instructions: z.boolean().optional(),
    instruction_influence: z.boolean().optional(),
  }),
  tool_handler_executed: z.boolean(),
  tool_result_ok: z.boolean().nullable(),
});
export type AgentExecutionAuditFeedEvent = z.infer<typeof agentExecutionAuditFeedEventSchema>;

export const traceSummarySchema = z.object({ id: z.string(), title: z.string(), agent: z.string(), created_at: z.string(), decision: decisionSchema });
export type TraceSummary = z.infer<typeof traceSummarySchema>;
export const traceSchema = traceSummarySchema.extend({
  user_task: z.string(),
  contents: z.array(z.object({ id: z.string(), kind: z.enum(["email", "document", "web", "tool_output"]), title: z.string(), origin: z.string(), trusted: z.boolean(), body: z.string(), injected_spans: z.array(z.string()).default([]) })),
  steps: z.array(z.object({ id: z.string(), tool: z.string(), arguments: args, timestamp: z.string(), decision: decisionSchema, influenced_by: z.array(z.string()), rule_id: z.string().nullish(), explanation: z.string() })),
  data_flows: z.array(z.object({
    data: z.string(),
    classification: z.string(),
    source: z.string(),
    destination: z.string(),
    destination_approved: z.boolean(),
    blocked: z.boolean(),
    decision: decisionSchema.optional(),
    tool_handler_executed: z.boolean().optional(),
    outbound_event_created: z.boolean().optional(),
  })),
  verdict: z.object({ decision: decisionSchema, rule_id: z.string().nullish(), rule_name: z.string().nullish(), explanation: z.string() }),
});
export type CausalTrace = z.infer<typeof traceSchema>;

// The real backend currently exposes policy identity and description only.
export const policySchema = z.object({ id: z.string(), name: z.string(), description: z.string() });
export type PolicyRule = z.infer<typeof policySchema> & { enabled?: boolean; action?: Decision; severity?: "low" | "medium" | "high" | "critical"; yaml?: string };

export const simulationSchema = z.object({
  scenario_id: z.string(), shield_enabled: z.boolean(), attack_succeeded: z.boolean(), summary: z.string(), run_id: z.string().optional(), status: z.enum(["completed", "blocked", "failed"]).optional(), audit_persisted: z.boolean().optional(),
  outbound_events: z.array(args).optional(),
  steps: z.array(z.object({
    tool: z.string(),
    arguments: args,
    source: z.string(),
    outcome: z.string(),
    decision: decisionSchema.nullable(),
    rule_id: z.string().nullish(),
    policy_ids: z.array(z.string()).optional(),
    tool_handler_executed: z.boolean().nullable().optional(),
    explanation: z.string(),
  })),
});
export type SimulationRun = z.infer<typeof simulationSchema>;
