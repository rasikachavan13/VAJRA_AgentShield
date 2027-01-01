import { createFileRoute } from "@tanstack/react-router";
import { ChevronDown, Search, X } from "lucide-react";
import { Fragment, useState } from "react";
import { z } from "zod";

import { DecisionBadge } from "@/components/agentshield/decision-badge";
import { AgentExecutionAuditDetails } from "@/components/agentshield/event-details";
import { PageHeader, Panel } from "@/components/agentshield/panel";
import { QueryState } from "@/components/agentshield/query-state";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { fetchAgentExecutionAuditEvents } from "@/lib/agentshield/api";
import { filterAgentExecutionAuditEvents } from "@/lib/agentshield/audit-filter";
import { useConnection, useShieldQuery } from "@/lib/agentshield/connection";
import { formatDateTime } from "@/lib/agentshield/format";
import { cn } from "@/lib/utils";

export const Route = createFileRoute("/audit")({
  validateSearch: z.object({
    q: z.string().optional(),
    status: z.string().optional(),
    tool: z.string().optional(),
    rule: z.string().optional(),
  }),
  head: () => ({
    meta: [
      { title: "Audit Logs | VAJRA AgentShield" },
      {
        name: "description",
        content: "Search persisted agent execution events and their recorded decisions.",
      },
      { property: "og:title", content: "Audit Logs | VAJRA AgentShield" },
      {
        property: "og:description",
        content: "Search persisted agent execution events and their recorded decisions.",
      },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
    ],
  }),
  component: Audit,
});

function FilterSelect({
  label,
  value,
  options,
  onChange,
}: {
  label: string;
  value: string | undefined;
  options: string[];
  onChange: (value: string | undefined) => void;
}) {
  return (
    <Select value={value ?? "all"} onValueChange={(v) => onChange(v === "all" ? undefined : v)}>
      <SelectTrigger aria-label={label} className="w-full">
        <SelectValue />
      </SelectTrigger>
      <SelectContent>
        <SelectItem value="all">
          All {label === "Rule IDs" ? "rule IDs" : label.toLowerCase()}
        </SelectItem>
        {options.map((option) => (
          <SelectItem key={option} value={option}>
            {option}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}

const unique = (values: string[]) => [...new Set(values)].sort();

function Audit() {
  const filters = Route.useSearch();
  const navigate = Route.useNavigate();
  const [openId, setOpenId] = useState<string | null>(null);
  const { baseUrl, isTrustedBackend } = useConnection();
  const hasTrustedBackend = Boolean(baseUrl) && isTrustedBackend;
  const logs = useShieldQuery("agent-execution-audit-feed", fetchAgentExecutionAuditEvents, {
    enabled: hasTrustedBackend,
  });
  const hasFilters = Object.values(filters).some(Boolean);

  const update = (patch: Record<string, string | undefined>) =>
    void navigate({
      to: ".",
      replace: true,
      resetScroll: false,
      search: (prev) =>
        Object.fromEntries(Object.entries({ ...prev, ...patch }).filter(([, v]) => v)),
    });

  return (
    <>
      <PageHeader
        eyebrow="Evidence"
        title="Audit Logs"
        description="Persisted agent execution events with their recorded decisions and explanations."
      />
      {!hasTrustedBackend ? (
        <Panel>
          <p className="py-6 text-center text-sm text-muted-foreground">
            Connect a trusted backend to view persisted agent execution events. Sample events are
            not shown here.
          </p>
        </Panel>
      ) : (
        <QueryState query={logs}>
          {(data) => {
            const rows = filterAgentExecutionAuditEvents(data, filters);
            return (
              <Panel>
                <div className="grid gap-3 md:grid-cols-[minmax(0,2fr)_repeat(3,minmax(0,1fr))_auto]">
                  <div className="relative">
                    <Search
                      className="absolute top-2.5 left-3 size-4 text-muted-foreground"
                      aria-hidden
                    />
                    <Input
                      value={filters.q ?? ""}
                      onChange={(e) => update({ q: e.target.value || undefined })}
                      placeholder="Search run ID, agent, tool, explanation…"
                      aria-label="Search audit logs"
                      className="pl-9"
                    />
                  </div>
                  <FilterSelect
                    label="Decisions"
                    value={filters.status}
                    options={["ALLOW", "BLOCK", "NOT_EVALUATED"]}
                    onChange={(status) => update({ status })}
                  />
                  <FilterSelect
                    label="Tools"
                    value={filters.tool}
                    options={unique(data.map((event) => event.tool_name))}
                    onChange={(tool) => update({ tool })}
                  />
                  <FilterSelect
                    label="Policy IDs"
                    value={filters.rule}
                    options={unique(data.flatMap((event) => event.policy_ids))}
                    onChange={(rule) => update({ rule })}
                  />
                  <Button
                    variant="ghost"
                    disabled={!hasFilters}
                    onClick={() =>
                      update({ q: undefined, status: undefined, tool: undefined, rule: undefined })
                    }
                  >
                    <X /> Clear
                  </Button>
                </div>
                <p className="mt-4 text-xs text-muted-foreground" aria-live="polite">
                  Showing {rows.length} of {data.length} entries
                </p>
                <div className="mt-2 overflow-x-auto">
                  <table className="w-full min-w-[46rem] text-left text-sm">
                    <thead className="text-xs uppercase tracking-wider text-muted-foreground">
                      <tr className="border-b">
                        {["Timestamp", "Agent", "Tool", "Mode", "Policy IDs", "Decision", ""].map(
                          (h) => (
                            <th key={h} scope="col" className="px-3 py-2 font-medium">
                              {h || <span className="sr-only">Details</span>}
                            </th>
                          ),
                        )}
                      </tr>
                    </thead>
                    <tbody>
                      {rows.map((event) => {
                        const id = `${event.run_id}:${event.sequence}`;
                        const open = openId === id;
                        return (
                          <Fragment key={id}>
                            <tr
                              className="cursor-pointer border-b transition-colors hover:bg-accent/50"
                              onClick={() => setOpenId(open ? null : id)}
                            >
                              <td className="px-3 py-3 font-mono text-xs whitespace-nowrap">
                                {formatDateTime(event.timestamp)}
                              </td>
                              <td className="px-3 py-3 text-muted-foreground">{event.agent_id}</td>
                              <td className="px-3 py-3 font-mono">{event.tool_name}</td>
                              <td className="px-3 py-3 font-mono text-xs">{event.mode}</td>
                              <td className="px-3 py-3 font-mono text-xs text-primary">
                                {event.policy_ids.join(", ") || "—"}
                              </td>
                              <td className="px-3 py-3">
                                <DecisionBadge decision={event.decision} />
                              </td>
                              <td className="px-3 py-3 text-right">
                                <button
                                  type="button"
                                  aria-expanded={open}
                                  aria-label={`Details for ${id}`}
                                  className="rounded-md p-1 hover:bg-accent"
                                >
                                  <ChevronDown
                                    className={cn(
                                      "size-4 transition-transform",
                                      open && "rotate-180",
                                    )}
                                  />
                                </button>
                              </td>
                            </tr>
                            {open ? (
                              <tr className="border-b bg-code/50">
                                <td colSpan={7} className="p-5">
                                  <div className="max-w-3xl">
                                    <AgentExecutionAuditDetails event={event} />
                                  </div>
                                </td>
                              </tr>
                            ) : null}
                          </Fragment>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
                {rows.length === 0 ? (
                  <p className="py-10 text-center text-sm text-muted-foreground">
                    {data.length === 0
                      ? "No persisted agent execution events yet."
                      : "No entries match these filters."}
                  </p>
                ) : null}
              </Panel>
            );
          }}
        </QueryState>
      )}
    </>
  );
}
