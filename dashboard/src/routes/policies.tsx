import { createFileRoute } from "@tanstack/react-router";
import { ShieldCheck } from "lucide-react";
import { z } from "zod";
import { PageHeader, Panel } from "@/components/agentshield/panel";
import { QueryState } from "@/components/agentshield/query-state";
import { fetchPolicyRules } from "@/lib/agentshield/api";
import { useShieldQuery } from "@/lib/agentshield/connection";

export const Route = createFileRoute("/policies")({
  validateSearch: z.object({ rule: z.string().optional(), tab: z.string().optional() }),
  head: () => ({ meta: [{ title: "Policy Management | VAJRA AgentShield" }] }),
  component: Policies,
});
function Policies() {
  const rules = useShieldQuery("policies", fetchPolicyRules);
  return <>
    <PageHeader eyebrow="Governance" title="Policy Management" description="Policy identifiers and descriptions returned by the AgentShield backend." />
    <QueryState query={rules}>{(data) => <div className="grid items-start gap-4 lg:grid-cols-2">
      {data.map((rule) => <Panel key={rule.id} title={<span className="flex items-center gap-2"><ShieldCheck className="size-4 text-primary" />{rule.name}</span>} description={rule.id}>
        <p className="text-sm leading-relaxed text-muted-foreground">{rule.description}</p>
      </Panel>)}
      {data.length === 0 ? <Panel><p className="text-sm text-muted-foreground">The backend has not returned any policy definitions.</p></Panel> : null}
      <p className="text-xs text-muted-foreground lg:col-span-2">The current backend exposes policy IDs, names and descriptions only. Editable status, severity, YAML definitions and human-approval actions are not available, so they are not displayed as if they were live backend data.</p>
    </div>}</QueryState>
  </>;
}
