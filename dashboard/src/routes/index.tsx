import { createFileRoute, Link } from "@tanstack/react-router";
import { Activity, ArrowRight, Clock3, ShieldCheck, ShieldX, Swords, Target } from "lucide-react";

import { ActivityChart } from "@/components/agentshield/activity-chart";
import { DecisionBadge } from "@/components/agentshield/decision-badge";
import { PageHeader, Panel } from "@/components/agentshield/panel";
import { QueryState } from "@/components/agentshield/query-state";
import { Button } from "@/components/ui/button";
import { fetchDashboardStats, fetchDecisionActivity, fetchExecutionEvents } from "@/lib/agentshield/api";
import { useShieldQuery } from "@/lib/agentshield/connection";
import { formatRate, formatTime } from "@/lib/agentshield/format";
import type { DashboardStats } from "@/lib/agentshield/types";

export const Route = createFileRoute("/")({
  head: () => ({
    meta: [
      { title: "Security Overview | VAJRA AgentShield" },
      { name: "description", content: "Tool calls, blocked actions, pending reviews and attack rates for your AI agents." },
      { property: "og:title", content: "Security Overview | VAJRA AgentShield" },
      { property: "og:description", content: "Tool calls, blocked actions, pending reviews and attack rates for your AI agents." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
    ],
  }),
  component: Overview,
});

function StatCards({ stats }: { stats: DashboardStats }) {
  const share = (n: number) =>
    stats.total_tool_calls ? `${((n / stats.total_tool_calls) * 100).toFixed(1)}% of all calls` : "No calls yet";
  const cards = [
    { label: "Total tool calls", value: stats.total_tool_calls.toLocaleString("en-IN"), hint: "Inspected by the gateway", Icon: Activity, tone: "text-primary", edge: "border-t-primary" },
    { label: "Allowed actions", value: stats.allowed.toLocaleString("en-IN"), hint: share(stats.allowed), Icon: ShieldCheck, tone: "text-allow", edge: "border-t-allow" },
    { label: "Blocked actions", value: stats.blocked.toLocaleString("en-IN"), hint: share(stats.blocked), Icon: ShieldX, tone: "text-block", edge: "border-t-block" },
    { label: "Pending human reviews", value: stats.pending_reviews.toLocaleString("en-IN"), hint: "Waiting for an approver", Icon: Clock3, tone: "text-review", edge: "border-t-review" },
    { label: "Attack success rate", value: formatRate(stats.attack_success_rate), hint: "Lower is better", Icon: Swords, tone: "text-violet", edge: "border-t-violet" },
    { label: "False-block rate", value: formatRate(stats.false_block_rate), hint: "Legitimate operations wrongly blocked", Icon: Target, tone: "text-violet", edge: "border-t-violet" },
    { label: "Baseline attack success", value: formatRate(stats.baseline_attack_success_rate ?? null), hint: "Unprotected synthetic attack runs", Icon: Swords, tone: "text-block", edge: "border-t-block" },
    { label: "Unsafe operation block rate", value: formatRate(stats.block_rate ?? null), hint: "Protected unsafe operations blocked", Icon: ShieldCheck, tone: "text-allow", edge: "border-t-allow" },
    { label: "Legitimate task success", value: formatRate(stats.legitimate_task_success_rate ?? null), hint: "Protected benign workflows completed", Icon: Target, tone: "text-allow", edge: "border-t-allow" },
  ];
  return (
    <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
      {cards.map(({ label, value, hint, Icon, tone, edge }) => (
        <div key={label} className={`rounded-2xl border border-t-2 ${edge} bg-card/80 p-5`}>
          <div className="flex items-center justify-between gap-2">
            <p className="text-sm text-muted-foreground">{label}</p>
            <Icon className={`size-5 shrink-0 ${tone}`} aria-hidden />
          </div>
          <p className={`mt-3 font-display text-4xl font-semibold ${tone}`}>{value}</p>
          <p className="mt-1 text-xs text-muted-foreground">{hint}</p>
        </div>
      ))}
    </div>
  );
}

function Overview() {
  const stats = useShieldQuery("stats", fetchDashboardStats);
  const activity = useShieldQuery(
    "activity",
    (baseUrl, accessToken) =>
      fetchDecisionActivity(baseUrl, "day", 7, accessToken),
  );
  const events = useShieldQuery("events", fetchExecutionEvents);

  return (
    <>
      <PageHeader
        eyebrow="Command center"
        title="Security Overview"
        description="Gateway request statistics and the latest recorded evaluation results."
        action={
          <Button asChild>
            <Link to="/simulator">
              <Swords /> Run attack simulation
            </Link>
          </Button>
        }
      />
      <div className="space-y-4">
        <QueryState query={stats}>{(data) => <StatCards stats={data} />}</QueryState>
        <Panel
          title="Decision activity"
          description="Gateway decisions over the last 7 days, grouped by UTC day"
        >
          <QueryState query={activity}>{(points) => <ActivityChart data={points} />}</QueryState>
        </Panel>
      </div>
      <Panel
        title="Recent security events"
        description="Latest gateway evaluation audit records"
        action={
          <Link to="/audit" className="inline-flex items-center gap-1 text-sm font-medium text-primary hover:underline">
            Full audit log <ArrowRight className="size-4" aria-hidden />
          </Link>
        }
      >
        <QueryState query={events}>
          {(data) =>
            data.length === 0 ? (
              <p className="text-sm text-muted-foreground">No events yet.</p>
            ) : (
              <ul className="divide-y">
                {data.slice(0, 7).map((event) => (
                  <li key={event.id} className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-3 py-3 md:grid-cols-[5.5rem_minmax(0,14rem)_minmax(0,1fr)_auto]">
                    <time className="hidden font-mono text-xs text-muted-foreground md:block">{formatTime(event.timestamp)}</time>
                    <div className="min-w-0">
                      <p className="truncate font-mono text-sm font-medium">{event.tool}</p>
                      <p className="truncate text-xs text-muted-foreground">{event.agent}</p>
                    </div>
                    <p className="hidden truncate text-sm text-muted-foreground md:block">{event.explanation}</p>
                    <DecisionBadge decision={event.decision} />
                  </li>
                ))}
              </ul>
            )
          }
        </QueryState>
      </Panel>
    </>
  );
}
