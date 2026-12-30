import { Link } from "@tanstack/react-router";
import { GitBranch } from "lucide-react";

import { formatDateTime } from "@/lib/agentshield/format";
import type { ExecutionEvent } from "@/lib/agentshield/types";

import { DecisionBadge } from "./decision-badge";
import { CodeBlock } from "./panel";

export function EventDetails({ event }: { event: ExecutionEvent }) {
  const facts = [
    ["Event", event.id],
    ["Time", formatDateTime(event.timestamp)],
    ["Agent", event.agent],
    ["Source", event.source],
    ["Rule", event.rule_id ?? "No rule reported"],
    ...(event.review_status ? [["Human review", event.review_status]] : []),
  ] as const;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="min-w-0 break-all font-mono text-base font-semibold">{event.tool}()</h3>
        <DecisionBadge decision={event.decision} />
      </div>
      <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-2 text-sm">
        {facts.map(([label, value]) => (
          <div key={label} className="contents">
            <dt className="text-muted-foreground">{label}</dt>
            <dd className="break-words font-mono text-xs leading-5">{value}</dd>
          </div>
        ))}
      </dl>
      <div>
        <p className="mb-1.5 text-xs uppercase tracking-wider text-muted-foreground">Arguments</p>
        <CodeBlock>{JSON.stringify(event.arguments, null, 2)}</CodeBlock>
      </div>
      <div>
        <p className="mb-1.5 text-xs uppercase tracking-wider text-muted-foreground">
          Gateway explanation
        </p>
        <p className="text-sm leading-relaxed">{event.explanation}</p>
      </div>
      {event.trace_id ? (
        <Link
          to="/traces"
          search={{ trace: event.trace_id }}
          className="inline-flex items-center gap-2 text-sm font-medium text-primary hover:underline"
        >
          <GitBranch className="size-4" aria-hidden />
          Open causal trace {event.trace_id}
        </Link>
      ) : null}
    </div>
  );
}
