import { summarizeArgs } from "./format";
import type { ExecutionEvent } from "./types";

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
