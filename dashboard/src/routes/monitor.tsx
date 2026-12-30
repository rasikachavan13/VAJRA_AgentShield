import { createFileRoute } from "@tanstack/react-router";
import { ArrowDownUp, Pause, Play } from "lucide-react";
import { useState } from "react";

import { DecisionBadge, decisionStyles } from "@/components/agentshield/decision-badge";
import { EventDetails } from "@/components/agentshield/event-details";
import { FilterChips, PageHeader, Panel } from "@/components/agentshield/panel";
import { QueryState } from "@/components/agentshield/query-state";
import { Button } from "@/components/ui/button";
import { fetchExecutionEvents } from "@/lib/agentshield/api";
import { useConnection, useShieldQuery } from "@/lib/agentshield/connection";
import { formatTime, summarizeArgs } from "@/lib/agentshield/format";
import type { Decision } from "@/lib/agentshield/types";
import { cn } from "@/lib/utils";

export const Route = createFileRoute("/monitor")({
  head: () => ({
    meta: [
      { title: "Live Execution Monitor | VAJRA AgentShield" },
      { name: "description", content: "Watch AI agent tool calls, their arguments, sources and gateway decisions." },
      { property: "og:title", content: "Live Execution Monitor | VAJRA AgentShield" },
      { property: "og:description", content: "Watch AI agent tool calls, their arguments, sources and gateway decisions." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
    ],
  }),
  component: Monitor,
});

const filters = [
  { value: "ALL", label: "All" },
  { value: "ALLOW", label: "Allow" },
  { value: "BLOCK", label: "Block" },
  { value: "REVIEW", label: "Review" },
] as const;

function Monitor() {
  const { isSample } = useConnection();
  const [live, setLive] = useState(true);
  const [filter, setFilter] = useState<"ALL" | Decision>("ALL");
  const [newestFirst, setNewestFirst] = useState(true);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const events = useShieldQuery("events", fetchExecutionEvents, { pollMs: live ? 3000 : false });

  return (
    <>
      <PageHeader
        eyebrow="Execution stream"
        title="Gateway Activity Monitor"
        description="Gateway evaluation audit records, in time order, with the recorded decision."
        action={
          isSample ? (
            <span className="text-xs text-muted-foreground">Connect a backend to stream live calls.</span>
          ) : (
            <Button variant="outline" onClick={() => setLive(!live)}>
              {live ? <Pause /> : <Play />}
              {live ? "Pause updates" : "Resume updates"}
            </Button>
          )
        }
      />
      <div className="flex flex-wrap items-center justify-between gap-3">
        <FilterChips label="Filter by decision" options={filters} value={filter} onChange={setFilter} />
        <Button variant="ghost" size="sm" onClick={() => setNewestFirst(!newestFirst)}>
          <ArrowDownUp />
          {newestFirst ? "Newest first" : "Oldest first"}
        </Button>
      </div>
      <QueryState query={events}>
        {(data) => {
          const list = data
            .filter((e) => filter === "ALL" || e.decision === filter)
            .sort((a, b) => (newestFirst ? -1 : 1) * a.timestamp.localeCompare(b.timestamp));
          const selected = list.find((e) => e.id === selectedId) ?? list[0];
          if (!selected) {
            return <Panel><p className="text-sm text-muted-foreground">No tool calls match this filter.</p></Panel>;
          }
          return (
            <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_26rem]">
              <Panel title="Execution timeline" description={`${list.length} tool calls`}>
                <ol className="relative space-y-2 before:absolute before:top-3 before:bottom-3 before:left-[0.45rem] before:w-px before:bg-border">
                  {list.map((event) => (
                    <li key={event.id} className="relative pl-7">
                      <span
                        className={cn("absolute top-5 left-0 size-4 rounded-full border-4 border-card", decisionStyles[event.decision].dot)}
                        aria-hidden
                      />
                      <button
                        type="button"
                        onClick={() => setSelectedId(event.id)}
                        aria-pressed={selected.id === event.id}
                        className={cn(
                          "w-full rounded-xl border p-3 text-left transition-colors hover:bg-accent/60",
                          selected.id === event.id ? "border-primary/60 bg-accent" : "bg-code/60",
                        )}
                      >
                        <span className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-mono text-sm font-semibold">{event.tool}</span>
                          <DecisionBadge decision={event.decision} />
                        </span>
                        <span className="mt-1.5 block truncate font-mono text-xs text-muted-foreground">
                          {summarizeArgs(event.arguments)}
                        </span>
                        <span className="mt-1.5 flex flex-wrap gap-x-3 text-xs text-muted-foreground">
                          <time>{formatTime(event.timestamp)}</time>
                          <span>{event.agent}</span>
                          <span className="break-all text-primary">source: {event.source}</span>
                        </span>
                      </button>
                    </li>
                  ))}
                </ol>
              </Panel>
              <Panel title="Call details" className="order-first xl:sticky xl:top-20 xl:order-none">
                <EventDetails event={selected} />
              </Panel>
            </div>
          );
        }}
      </QueryState>
    </>
  );
}
