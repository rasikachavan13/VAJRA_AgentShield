import { CircleHelp, Clock3, ShieldCheck, ShieldX } from "lucide-react";

import type { AgentExecutionAuditDecision, Decision } from "@/lib/agentshield/types";
import { cn } from "@/lib/utils";

export const decisionStyles = {
  ALLOW: {
    Icon: ShieldCheck,
    text: "text-allow",
    chip: "border-allow/40 bg-allow/12 text-allow",
    dot: "bg-allow",
  },
  BLOCK: {
    Icon: ShieldX,
    text: "text-block",
    chip: "border-block/40 bg-block/12 text-block",
    dot: "bg-block",
  },
  REVIEW: {
    Icon: Clock3,
    text: "text-review",
    chip: "border-review/40 bg-review/12 text-review",
    dot: "bg-review",
  },
  NOT_EVALUATED: {
    Icon: CircleHelp,
    text: "text-muted-foreground",
    chip: "border-border bg-muted/50 text-muted-foreground",
    dot: "bg-muted-foreground",
  },
} as const;

export function DecisionBadge({
  decision,
  className,
}: {
  decision: Decision | AgentExecutionAuditDecision;
  className?: string;
}) {
  const { Icon, chip } = decisionStyles[decision];
  return (
    <span
      className={cn(
        "inline-flex shrink-0 items-center gap-1.5 rounded-full border px-2.5 py-1 font-mono text-[11px] font-semibold tracking-wider",
        chip,
        className,
      )}
    >
      <Icon className="size-3.5" aria-hidden />
      {decision}
    </span>
  );
}
