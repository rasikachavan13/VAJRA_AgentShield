import { ShieldCheck } from "lucide-react";
import type { ReactNode } from "react";

import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { useAuth } from "@/lib/agentshield/auth";
import { useConnection } from "@/lib/agentshield/connection";

export function AuthenticationGate({ children }: { children: ReactNode }) {
  const { baseUrl, isSample, isTrustedBackend, ready } = useConnection();
  const auth = useAuth();

  if (!ready || (baseUrl && isTrustedBackend && auth.status === "loading")) {
    return (
      <div className="space-y-3" aria-busy="true" aria-label="Loading authentication">
        <Skeleton className="h-10 w-full" />
        <Skeleton className="h-32 w-full" />
      </div>
    );
  }
  if (isSample) return children;

  if (!baseUrl || !isTrustedBackend) {
    return (
      <section className="mx-auto flex min-h-[50vh] max-w-xl items-center">
        <div className="w-full rounded-2xl border bg-card/80 p-6">
          <div className="flex items-center gap-3">
            <ShieldCheck className="size-6 text-primary" aria-hidden />
            <h1 className="font-display text-xl font-semibold">
              Live backend configuration required
            </h1>
          </div>
          <p className="mt-3 text-sm text-muted-foreground">
            Configure VITE_AGENTSHIELD_API_URL for this deployment, or select a trusted local
            backend. For security, OIDC access tokens are sent only to the configured backend
            origin.
          </p>
        </div>
      </section>
    );
  }
  if (auth.status === "authenticated") return children;

  const configured = auth.configured;
  return (
    <section className="mx-auto flex min-h-[50vh] max-w-xl items-center">
      <div className="w-full rounded-2xl border bg-card/80 p-6">
        <div className="flex items-center gap-3">
          <ShieldCheck className="size-6 text-primary" aria-hidden />
          <h1 className="font-display text-xl font-semibold">
            {configured ? "Sign in to AgentShield" : "Authentication configuration required"}
          </h1>
        </div>
        <p className="mt-3 text-sm text-muted-foreground">
          {configured
            ? "Sign in with your organization's identity provider to access live AgentShield data."
            : "Live backend access requires OIDC. Configure VITE_OIDC_AUTHORITY, VITE_OIDC_CLIENT_ID, and VITE_OIDC_SCOPE for this dashboard deployment."}
        </p>
        {auth.error ? (
          <p
            role="alert"
            className="mt-4 rounded-lg border border-block/40 bg-block/10 p-3 text-sm text-block"
          >
            {auth.error}
          </p>
        ) : null}
        {configured ? (
          <Button className="mt-5" onClick={() => void auth.signIn()}>
            Sign in with OIDC
          </Button>
        ) : null}
      </div>
    </section>
  );
}
