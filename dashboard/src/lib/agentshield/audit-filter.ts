import { summarizeArgs } from "./format";
import type { AgentExecutionAuditFeedEvent, ExecutionEvent } from "./types";

export interface AuditFilters {
  q?: string | undefined;
  status?: string | undefined;
  tool?: string | undefined;
  rule?: string | undefined;
}

export function filterAuditLogs(events: ExecutionEvent[], { q, status, tool, rule }: AuditFilters) {
  const needle = q?.trim().toLowerCase();
  return events.filter(
    (e) =>
      (!status || e.decision === status) &&
      (!tool || e.tool === tool) &&
      (!rule || e.rule_id === rule) &&
      (!needle ||
        [e.id, e.tool, e.agent, e.source, e.rule_id ?? "", e.explanation, summarizeArgs(e.arguments)]
          .join(" ")
          .toLowerCase()
          .includes(needle)),
  );
}

export function filterAgentExecutionAuditEvents(
  events: AgentExecutionAuditFeedEvent[],
  { q, status, tool, rule }: AuditFilters,
) {
  const needle = q?.trim().toLowerCase();
  return events.filter(
    (event) =>
      (!status || event.decision === status) &&
      (!tool || event.tool_name === tool) &&
      (!rule || event.policy_ids.includes(rule)) &&
      (!needle ||
        [
          event.run_id,
          event.agent_id,
          event.session_id,
          event.tool_name,
          event.mode,
          event.status,
          ...event.policy_ids,
          event.reason,
          event.explanation,
        ]
          .join(" ")
          .toLowerCase()
          .includes(needle)),
  );
}
