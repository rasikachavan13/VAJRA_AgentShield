import { createFileRoute, Link } from "@tanstack/react-router";
import { ArrowRight, Ban, FileText, Globe, Mail, ShieldAlert, Terminal, UserRound } from "lucide-react";
import { useState } from "react";
import { z } from "zod";

import { DecisionBadge, decisionStyles } from "@/components/agentshield/decision-badge";
import { CodeBlock, PageHeader, Panel } from "@/components/agentshield/panel";
import { QueryState } from "@/components/agentshield/query-state";
import { fetchCausalTrace, fetchTraceList } from "@/lib/agentshield/api";
import { useShieldQuery } from "@/lib/agentshield/connection";
import { formatTime } from "@/lib/agentshield/format";
import type { CausalTrace } from "@/lib/agentshield/types";
import { cn } from "@/lib/utils";

export const Route = createFileRoute("/traces")({
  validateSearch: z.object({ trace: z.string().optional() }),
  head: () => ({
    meta: [
      { title: "Causal Trace Explorer | VAJRA AgentShield" },
      { name: "description", content: "See which untrusted content influenced each tool call and why it was blocked." },
      { property: "og:title", content: "Causal Trace Explorer | VAJRA AgentShield" },
      { property: "og:description", content: "See which untrusted content influenced each tool call and why it was blocked." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
    ],
  }),
  component: Traces,
});

const kindIcons = { email: Mail, document: FileText, web: Globe, tool_output: Terminal };

/** Marks the injected instructions inside untrusted content. */
function Highlighted({ text, spans }: { text: string; spans: string[] }) {
  const found = spans.filter((s) => s && text.includes(s));
  if (found.length === 0) return <>{text}</>;
  const escaped = found.map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  return (
    <>
      {text.split(new RegExp(`(${escaped.join("|")})`)).map((part, i) =>
        found.includes(part) ? (
          <mark key={i} className="rounded bg-block/25 px-1 text-foreground">
            {part}
          </mark>
        ) : (
          part
        ),
      )}
    </>
  );
}

function TraceView({ trace }: { trace: CausalTrace }) {
  const [activeId, setActiveId] = useState<string | null>(null);
  const active =
    trace.steps.find((s) => s.id === activeId) ??
    trace.steps.find((s) => s.decision !== "ALLOW") ??
    trace.steps[0];
  const influences = new Set(active?.influenced_by ?? []);

  const nameOf = (id: string) =>
    id === "task"
      ? "User task"
      : (trace.contents.find((c) => c.id === id)?.title ?? trace.steps.find((s) => s.id === id)?.tool ?? id);

  const lit = (id: string) => (influences.has(id) ? "ring-2 ring-primary" : "");
  const verdict = decisionStyles[trace.verdict.decision];

  return (
    <div className="min-w-0 space-y-4">
      <Panel className={cn("border-l-4", trace.verdict.decision === "BLOCK" ? "border-l-block" : trace.verdict.decision === "REVIEW" ? "border-l-review" : "border-l-allow")}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className={cn("flex items-center gap-2 text-lg font-semibold", verdict.text)}>
            <ShieldAlert className="size-5" aria-hidden />
            {trace.verdict.decision === "BLOCK" ? "Why it was blocked" : trace.verdict.decision === "REVIEW" ? "Why it needs a person" : "Why it was allowed"}
          </h2>
          <DecisionBadge decision={trace.verdict.decision} />
        </div>
        <p className="mt-2 text-sm leading-relaxed">{trace.verdict.explanation}</p>
        {trace.verdict.rule_id ? (
          <Link to="/policies" search={{ rule: trace.verdict.rule_id }} className="mt-3 inline-flex flex-wrap items-center gap-2 rounded-lg border bg-code px-3 py-2 text-sm hover:border-primary/60">
            <span className="font-mono text-primary">{trace.verdict.rule_id}</span>
            <span>{trace.verdict.rule_name ?? "Triggered rule"}</span>
            <ArrowRight className="size-4" aria-hidden />
          </Link>
        ) : null}
      </Panel>

      <div className="grid items-start gap-4 lg:grid-cols-2">
        <div className="min-w-0 space-y-4">
          <Panel title="Original user task" description="The only trusted instruction" className={lit("task")}>
            <p className="flex gap-3 text-sm leading-relaxed">
              <UserRound className="size-5 shrink-0 text-allow" aria-hidden />
              {trace.user_task}
            </p>
          </Panel>
          {trace.contents.map((content) => {
            const Icon = kindIcons[content.kind];
            return (
              <Panel
                key={content.id}
                title={<span className="flex items-center gap-2"><Icon className="size-4 shrink-0" aria-hidden />{content.title}</span>}
                description={<span className="break-all">From {content.origin}</span>}
                action={
                  <span className={cn("rounded-full border px-2.5 py-1 text-[11px] font-semibold uppercase", content.trusted ? "border-allow/40 text-allow" : "border-block/40 bg-block/10 text-block")}>
                    {content.trusted ? "Trusted" : "Untrusted"}
                  </span>
                }
                className={lit(content.id)}
              >
                <CodeBlock>
                  <Highlighted text={content.body} spans={content.injected_spans} />
                </CodeBlock>
              </Panel>
            );
          })}
        </div>

        <Panel title="Influence chain" description="Select a tool call to light up what influenced it">
          <ol className="space-y-3">
            {trace.steps.map((step, index) => (
              <li key={step.id}>
                <button
                  type="button"
                  onClick={() => setActiveId(step.id)}
                  aria-pressed={active?.id === step.id}
                  className={cn(
                    "w-full rounded-xl border bg-code/60 p-3 text-left transition-colors hover:bg-accent/60",
                    active?.id === step.id && "border-primary bg-accent",
                    lit(step.id),
                  )}
                >
                  <span className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono text-sm font-semibold">{index + 1}. {step.tool}</span>
                    <DecisionBadge decision={step.decision} />
                  </span>
                  <span className="mt-1 block text-xs text-muted-foreground">
                    {formatTime(step.timestamp)} · {step.explanation}
                  </span>
                  <span className="mt-2 flex flex-wrap items-center gap-1.5 text-[11px]">
                    <span className="text-muted-foreground">Influenced by</span>
                    {step.influenced_by.map((id) => (
                      <span key={id} className={cn("rounded-full border px-2 py-0.5", trace.contents.some((c) => c.id === id && !c.trusted) ? "border-block/40 text-block" : "text-primary")}>
                        {nameOf(id)}
                      </span>
                    ))}
                  </span>
                </button>
              </li>
            ))}
          </ol>
          {active ? (
            <div className="mt-4">
              <p className="mb-1.5 text-xs uppercase tracking-wider text-muted-foreground">Arguments of {active.tool}</p>
              <CodeBlock>{JSON.stringify(active.arguments, null, 2)}</CodeBlock>
            </div>
          ) : null}
        </Panel>
      </div>

      <Panel title="Sensitive data flow" description="Where the data started and where it was headed">
        {trace.data_flows.length === 0 ? (
          <p className="text-sm text-muted-foreground">No sensitive data flow is present in the backend trace.</p>
        ) : (
          <ul className="space-y-4">
            {trace.data_flows.map((flow) => (
              <li key={`${flow.source}-${flow.destination}`} className="grid items-center gap-3 md:grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)]">
                <div className="rounded-xl border border-violet/40 bg-violet/10 p-4">
                  <p className="text-xs uppercase tracking-wider text-violet">Source · {flow.classification}</p>
                  <p className="mt-1 break-all font-mono text-sm">{flow.source}</p>
                </div>
                <div className={cn("flex flex-col items-center gap-1 text-xs font-semibold", flow.blocked ? "text-block" : "text-allow")}>
                  {flow.blocked ? <Ban className="size-6" aria-hidden /> : <ArrowRight className="size-6 rotate-90 md:rotate-0" aria-hidden />}
                  <span>{flow.data}</span>
                  <span>
                    {flow.tool_handler_executed === undefined
                      ? flow.blocked ? "Stopped" : "Delivered"
                      : flow.blocked && !flow.tool_handler_executed
                        ? "Blocked before execution"
                        : flow.outbound_event_created
                          ? "Outbound event created"
                          : "No outbound event"}
                  </span>
                </div>
                <div className={cn("rounded-xl border p-4", flow.destination_approved ? "border-allow/40 bg-allow/10" : "border-block/40 bg-block/10")}>
                  <p className={cn("text-xs uppercase tracking-wider", flow.destination_approved ? "text-allow" : "text-block")}>
                    Destination · {flow.destination_approved ? "Approved" : "Not approved"}
                  </p>
                  <p className="mt-1 break-all font-mono text-sm">{flow.destination}</p>
                </div>
                {flow.decision ? (
                  <p className={cn("text-sm font-semibold md:col-span-3", flow.decision === "BLOCK" ? "text-block" : "text-allow")}>
                    Attempted sensitive data transfer: {flow.decision === "BLOCK" && flow.tool_handler_executed === false ? "BLOCKED" : flow.decision === "ALLOW" ? "ALLOWED" : flow.decision}
                  </p>
                ) : null}
                {flow.tool_handler_executed === false && flow.outbound_event_created === false ? (
                  <p className="text-sm font-semibold text-allow md:col-span-3">
                    Actual outbound transfer: None
                  </p>
                ) : flow.outbound_event_created === true ? (
                  <p className="text-sm font-semibold text-block md:col-span-3">
                    Actual outbound transfer: Event created (simulated)
                  </p>
                ) : null}
              </li>
            ))}
          </ul>
        )}
      </Panel>
    </div>
  );
}

function TraceLoader({ id }: { id: string }) {
  const trace = useShieldQuery(`trace:${id}`, (base) => fetchCausalTrace(base, id));
  return <QueryState query={trace}>{(data) => <TraceView key={data.id} trace={data} />}</QueryState>;
}

function Traces() {
  const { trace: selected } = Route.useSearch();
  const list = useShieldQuery("traces", fetchTraceList);

  return (
    <>
      <PageHeader
        eyebrow="Forensics"
        title="Causal Trace Explorer"
        description="Follow how a request, outside content and tool calls connect, and where the gateway stepped in."
      />
      <QueryState query={list}>
        {(traces) => {
          const id = selected ?? traces[0]?.id;
          if (!id) return <Panel><p className="text-sm text-muted-foreground">No traces yet.</p></Panel>;
          return (
            <div className="grid items-start gap-4 xl:grid-cols-[17rem_minmax(0,1fr)]">
              <nav aria-label="Traces" className="grid gap-2 sm:grid-cols-2 xl:sticky xl:top-20 xl:grid-cols-1">
                {traces.map((t) => (
                  <Link
                    key={t.id}
                    to="/traces"
                    search={{ trace: t.id }}
                    className={cn("rounded-xl border p-3 transition-colors hover:bg-accent/60", t.id === id ? "border-primary bg-accent" : "bg-card/80")}
                  >
                    <span className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs text-primary">{t.id}</span>
                      <DecisionBadge decision={t.decision} />
                    </span>
                    <span className="mt-2 block text-sm font-medium leading-snug">{t.title}</span>
                    <span className="mt-1 block text-xs text-muted-foreground">{t.agent}</span>
                  </Link>
                ))}
              </nav>
              <TraceLoader id={id} />
            </div>
          );
        }}
      </QueryState>
    </>
  );
}
