import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Check, X } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { submitReview } from "@/lib/agentshield/api";
import { useConnection } from "@/lib/agentshield/connection";
import { formatDateTime } from "@/lib/agentshield/format";
import type { ExecutionEvent } from "@/lib/agentshield/types";

import { DecisionBadge } from "./decision-badge";
import { CodeBlock, Panel } from "./panel";

function ReviewCard({ event }: { event: ExecutionEvent }) {
  const { baseUrl } = useConnection();
  const queryClient = useQueryClient();
  const [note, setNote] = useState("");
  const [preview, setPreview] = useState<string | null>(null);

  const review = useMutation({
    mutationFn: (approve: boolean) => submitReview(baseUrl, event.id, { approve, note }),
    onSuccess: async (result, approve) => {
      if (!result.sent) {
        setPreview(approve ? "Approve" : "Reject");
        return;
      }
      toast.success(`Backend recorded: ${result.event.review_status ?? result.event.decision}`);
      await queryClient.invalidateQueries({ queryKey: ["agentshield"] });
    },
    onError: (error) => toast.error(error.message),
  });

  return (
    <Panel className="border-l-4 border-l-review">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="font-mono text-base font-semibold">{event.tool}()</h3>
        <DecisionBadge decision={event.decision} />
      </div>
      <p className="mt-1 text-xs text-muted-foreground">
        {event.id} · {event.agent} · {formatDateTime(event.timestamp)} · source: {event.source}
      </p>
      <p className="mt-3 text-sm">
        {event.rule_id ? <span className="mr-2 font-mono text-primary">{event.rule_id}</span> : null}
        {event.explanation}
      </p>
      <CodeBlock className="mt-3">{JSON.stringify(event.arguments, null, 2)}</CodeBlock>
      <Textarea
        value={note}
        onChange={(e) => setNote(e.target.value)}
        placeholder="Reviewer note (optional)"
        aria-label={`Reviewer note for ${event.id}`}
        className="mt-3"
        rows={2}
      />
      <div className="mt-3 flex flex-wrap gap-2">
        <Button className="bg-allow text-background hover:bg-allow/85" onClick={() => review.mutate(true)} disabled={review.isPending}>
          <Check /> Approve
        </Button>
        <Button variant="destructive" onClick={() => review.mutate(false)} disabled={review.isPending}>
          <X /> Reject
        </Button>
      </div>
      {preview ? (
        <p role="status" className="mt-3 rounded-lg border border-review/40 bg-review/10 px-3 py-2 text-xs text-review">
          You chose {preview}. Nothing was sent or executed: connect the backend to record real approvals.
        </p>
      ) : null}
    </Panel>
  );
}

export function ReviewQueue({ events }: { events: ExecutionEvent[] }) {
  const pending = events.filter((e) => e.decision === "REVIEW" && e.review_status === "pending");
  if (pending.length === 0) {
    return (
      <Panel>
        <p className="text-sm text-muted-foreground">Nothing is waiting for approval.</p>
      </Panel>
    );
  }
  return (
    <div className="grid items-start gap-4 lg:grid-cols-2">
      {pending.map((event) => (
        <ReviewCard key={`${event.id}|${event.timestamp}`} event={event} />
      ))}
    </div>
  );
}
