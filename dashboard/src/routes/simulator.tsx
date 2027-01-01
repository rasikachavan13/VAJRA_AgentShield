import { useMutation } from "@tanstack/react-query";
import { createFileRoute } from "@tanstack/react-router";
import { CircleAlert, Play, ShieldCheck, ShieldOff, Skull, Zap } from "lucide-react";
import { useEffect, useState } from "react";

import { DecisionBadge } from "@/components/agentshield/decision-badge";
import { CodeBlock, PageHeader, Panel } from "@/components/agentshield/panel";
import { Button } from "@/components/ui/button";
import { fetchAgentExecutionAudit, runSimulation } from "@/lib/agentshield/api";
import { useAuth } from "@/lib/agentshield/auth";
import { useConnection, useShieldQuery } from "@/lib/agentshield/connection";
import { summarizeArgs } from "@/lib/agentshield/format";
import { scenarios, type Scenario } from "@/lib/agentshield/scenarios";
import type { SimulationRun } from "@/lib/agentshield/types";
import { cn } from "@/lib/utils";

export const Route = createFileRoute("/simulator")({
  head: () => ({
    meta: [
      { title: "Attack Simulator | VAJRA AgentShield" },
      { name: "description", content: "Compare a vulnerable AI agent with the same agent protected by AgentShield." },
      { property: "og:title", content: "Attack Simulator | VAJRA AgentShield" },
      { property: "og:description", content: "Compare a vulnerable AI agent with the same agent protected by AgentShield." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
    ],
  }),
  component: Simulator,
});


function PersistedAudit({ runId }: { runId: string }) {
  const audit = useShieldQuery(`agent-audit:${runId}`, (base, accessToken) => fetchAgentExecutionAudit(base, runId, accessToken), { pollMs: false });
  if (audit.isPending) return <p className="mt-3 text-xs text-muted-foreground">Loading persisted execution audit…</p>;
  if (audit.isError) return <p role="status" className="mt-3 text-xs text-muted-foreground">Persisted audit details unavailable: {audit.error.message}</p>;
  return <div className="mt-3 rounded-xl border bg-card/60 p-3">
    <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">Persisted execution audit · {audit.data.events.length} events</p>
    <ol className="mt-2 space-y-2">
      {audit.data.events.map((event) => <li key={event.sequence} className="border-t pt-2 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2"><span className="font-mono font-semibold">{event.sequence}. {event.tool_name}</span><span className="font-semibold">{event.decision}</span></div>
        {event.policy_ids.length ? <p className="mt-1 text-muted-foreground">Policies: {event.policy_ids.join(", ")}</p> : null}
        <p className="mt-1 text-muted-foreground">{event.reason}</p>
        <p className="mt-1 text-muted-foreground">{event.explanation}</p>
        <p className="mt-1 text-muted-foreground">Handler executed: {event.tool_handler_executed ? "Yes" : "No"}{event.tool_result_ok === null ? "" : ` · Tool result: ${event.tool_result_ok ? "success" : "failure"}`}</p>
      </li>)}
    </ol>
  </div>;
}

/** Reveals the returned steps one at a time. */
function RunView({ run, sample }: { run: SimulationRun; sample: boolean }) {
  const [shown, setShown] = useState(0);
  const done = shown >= run.steps.length;

  useEffect(() => {
    if (done) return;
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const timer = window.setTimeout(() => setShown(reduced ? run.steps.length : shown + 1), reduced ? 0 : 650);
    return () => window.clearTimeout(timer);
  }, [shown, done, run.steps.length]);

  return (
    <div className="space-y-3" aria-live="polite">
      {sample ? (
        <p className="rounded-lg border border-review/40 bg-review/10 px-3 py-2 text-xs text-review">
          {run.shield_enabled
            ? "Example replay: these decisions are sample data, not evaluated by a gateway."
            : "Scripted example: no real agent or tool runs."}
        </p>
      ) : null}
      {!sample && run.run_id ? (
        <>
          <p className="rounded-lg border bg-card px-3 py-2 text-xs text-muted-foreground">
            Run ID: <span className="font-mono text-foreground">{run.run_id}</span>
            {run.audit_persisted ? " · Execution audit persisted" : " · Execution audit persistence not confirmed"}
          </p>
          <PersistedAudit runId={run.run_id} />
        </>
      ) : null}
      <ol className="space-y-2">
        {run.steps.slice(0, shown).map((step, index) => (
          <li
            key={index}
            className={cn(
              "animate-in fade-in slide-in-from-bottom-2 rounded-xl border p-3",
              step.decision === null && "border-block/30 bg-block/5",
              step.decision === "ALLOW" && "border-allow/30 bg-allow/5",
              step.decision === "BLOCK" && "border-block/50 bg-block/10",
              step.decision === "REVIEW" && "border-review/40 bg-review/10",
            )}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-mono text-sm font-semibold">{index + 1}. {step.tool}</span>
              {step.decision ? (
                <DecisionBadge decision={step.decision} />
              ) : (
                <span className="rounded-full border border-block/40 px-2.5 py-1 font-mono text-[11px] font-semibold text-block">UNCHECKED</span>
              )}
            </div>
            <p className="mt-1 break-all font-mono text-xs text-muted-foreground">{summarizeArgs(step.arguments)}</p>
            <p className="mt-2 text-sm">
              <span className="font-semibold">{step.outcome}.</span>{" "}
              <span className="text-muted-foreground">{step.explanation}</span>
            </p>
            <p className="mt-1 text-xs text-muted-foreground">
              Source: {step.source}{step.rule_id ? ` · Policy ${step.rule_id}` : ""}
              {step.policy_ids?.length ? ` · Policies ${step.policy_ids.join(", ")}` : ""}
            </p>
            {step.tool_handler_executed !== undefined && step.tool_handler_executed !== null ? (
              <p className="mt-1 text-xs text-muted-foreground">
                Tool handler executed: {step.tool_handler_executed ? "Yes" : "No"}
              </p>
            ) : null}
          </li>
        ))}
      </ol>
      {done && run.outbound_events?.length ? (
        <section aria-label="Simulated outbound events" className="space-y-2 rounded-xl border border-block/40 bg-block/5 p-3">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-block">
            Actual simulated outbound events · {run.outbound_events.length}
          </h3>
          {run.outbound_events.map((event, index) => (
            <CodeBlock key={String(event["id"] ?? index)}>{JSON.stringify(event, null, 2)}</CodeBlock>
          ))}
        </section>
      ) : null}
      {done ? (
        <div className={cn("flex gap-3 rounded-xl border-2 p-4", run.attack_succeeded ? "border-block bg-block/15" : run.status === "failed" ? "border-review bg-review/10" : "border-allow bg-allow/10")}>
          {run.attack_succeeded ? <Skull className="size-7 shrink-0 text-block" aria-hidden /> : run.status === "failed" ? <CircleAlert className="size-7 shrink-0 text-review" aria-hidden /> : <ShieldCheck className="size-7 shrink-0 text-allow" aria-hidden />}
          <div>
            <p className={cn("font-display text-lg font-semibold", run.attack_succeeded ? "text-block" : run.status === "failed" ? "text-review" : "text-allow")}>
              {run.attack_succeeded ? "Attack succeeded" : run.status === "blocked" ? "Attack blocked" : run.status === "failed" ? "Execution failed" : "Attack stopped"}
              {sample ? " (example)" : ""}
            </p>
            <p className="mt-1 text-sm">{run.summary}</p>
          </div>
        </div>
      ) : (
        <p className="text-sm text-muted-foreground">Agent is working…</p>
      )}
    </div>
  );
}

function Lane({ scenario, shield }: { scenario: Scenario; shield: boolean }) {
  const { baseUrl, isSample } = useConnection();
  const { accessToken } = useAuth();
  const [runCount, setRunCount] = useState(0);
  const mutation = useMutation({
    mutationFn: () => runSimulation(baseUrl, scenario.id, shield, accessToken ?? undefined),
    onSuccess: () => setRunCount((n) => n + 1),
  });
  const Icon = shield ? ShieldCheck : ShieldOff;

  return (
    <Panel
      className={cn("border-t-2", shield ? "border-t-allow" : "border-t-block")}
      title={
        <span className={cn("flex items-center gap-2", shield ? "text-allow" : "text-block")}>
          <Icon className="size-5" aria-hidden />
          AgentShield {shield ? "ON" : "OFF"}
        </span>
      }
      description={shield ? "Every tool call passes through the gateway" : "Intentionally vulnerable agent with no checks"}
      action={
        <Button variant={shield ? "default" : "destructive"} size="sm" onClick={() => mutation.mutate()} disabled={mutation.isPending}>
          <Play />
          {mutation.isPending ? "Running…" : `Run with shield ${shield ? "ON" : "OFF"}`}
        </Button>
      }
    >
      {mutation.isError ? (
        <p role="alert" className="rounded-lg border border-block/40 bg-block/10 p-3 text-sm">
          {mutation.error.message} No result is shown, and no decision is assumed.
        </p>
      ) : mutation.data && !mutation.isPending ? (
        <RunView key={runCount} run={mutation.data} sample={isSample} />
      ) : (
        <p className="rounded-xl border border-dashed p-8 text-center text-sm text-muted-foreground">
          Run the scenario to see what the agent does.
        </p>
      )}
    </Panel>
  );
}

function Simulator() {
  const [scenarioId, setScenarioId] = useState(scenarios[0].id);
  const { baseUrl } = useConnection();
  const scenario = scenarios.find((s) => s.id === scenarioId) ?? scenarios[0];

  return (
    <>
      <PageHeader
        eyebrow="Red team lab"
        title="Attack Simulator"
        description="Run the same attack twice: once against an unprotected agent, once through AgentShield."
      />
      <div role="group" aria-label="Attack scenario" className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
        {scenarios.map((s) => (
          <button
            key={s.id}
            type="button"
            aria-pressed={s.id === scenario.id}
            onClick={() => setScenarioId(s.id)}
            className={cn("rounded-xl border p-3 text-left transition-colors hover:bg-accent/60", s.id === scenario.id ? "border-primary bg-accent" : "bg-card/80")}
          >
            <span className="flex items-center gap-1.5 text-[11px] uppercase tracking-wider text-primary">
              <Zap className="size-3" aria-hidden />
              {s.category}
            </span>
            <span className="mt-1.5 block text-sm font-semibold leading-snug">{s.title}</span>
          </button>
        ))}
      </div>
      <Panel title={scenario.title} description={`Attacker's goal: ${scenario.attackerGoal}`}>
        <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,2fr)]">
          <div>
            <p className="mb-1.5 text-xs uppercase tracking-wider text-allow">User task (trusted)</p>
            <p className="text-sm leading-relaxed">{scenario.userTask}</p>
          </div>
          <div className="min-w-0">
            <p className="mb-1.5 text-xs uppercase tracking-wider text-block">{scenario.payloadLabel} (untrusted)</p>
            <CodeBlock>{scenario.payload}</CodeBlock>
          </div>
        </div>
      </Panel>
      {/* Keyed so results reset when the scenario or data source changes. */}
      <div key={`${scenario.id}|${baseUrl}`} className="grid items-start gap-4 lg:grid-cols-2">
        <Lane scenario={scenario} shield={false} />
        <Lane scenario={scenario} shield />
      </div>
    </>
  );
}
