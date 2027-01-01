import { useQuery } from "@tanstack/react-query";
import { Settings2 } from "lucide-react";
import { useState, type FormEvent } from "react";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { checkHealth, normalizeBaseUrl } from "@/lib/agentshield/api";
import { useAuth } from "@/lib/agentshield/auth";
import { useConnection } from "@/lib/agentshield/connection";
import { cn } from "@/lib/utils";

import { ThemeToggle } from "./theme-toggle";

function ConnectionStatus() {
  const { baseUrl, ready, isSample, isTrustedBackend } = useConnection();
  const health = useQuery({
    queryKey: ["agentshield", "health", baseUrl],
    queryFn: () => checkHealth(baseUrl),
    enabled: ready && !isSample && isTrustedBackend,
    refetchInterval: 15_000,
    retry: false,
  });

  const [label, tone] = !ready
    ? ["Starting", "text-muted-foreground"]
    : isSample
      ? ["Sample data", "text-review"]
      : !baseUrl
        ? ["Backend not configured", "text-review"]
        : !isTrustedBackend
          ? ["Backend URL not trusted", "text-block"]
          : health.isError
            ? ["Backend unreachable", "text-block"]
            : health.data
              ? ["Backend connected", "text-allow"]
              : ["Connecting", "text-muted-foreground"];

  return (
    <span
      data-testid="connection-status"
      className={cn(
        "inline-flex items-center gap-2 rounded-full border bg-card px-3 py-1.5 text-xs font-medium",
        tone,
      )}
    >
      <span className="size-2 rounded-full bg-current" aria-hidden />
      {label}
    </span>
  );
}

function ConnectionForm({ onDone }: { onDone: () => void }) {
  const { baseUrl, setBaseUrl } = useConnection();
  const [value, setValue] = useState(baseUrl);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);
  const [testing, setTesting] = useState(false);

  const validUrl = () => {
    const url = normalizeBaseUrl(value);
    if (!url)
      setMessage({ ok: false, text: "Enter a full address, such as http://localhost:8000" });
    return url;
  };

  const test = async () => {
    const url = validUrl();
    if (!url) return;
    setTesting(true);
    try {
      const health = await checkHealth(url);
      setMessage({ ok: true, text: `Connected. Backend status: ${health.status}` });
    } catch (error) {
      setMessage({
        ok: false,
        text: error instanceof Error ? error.message : "Connection failed.",
      });
    } finally {
      setTesting(false);
    }
  };

  const save = (event: FormEvent) => {
    event.preventDefault();
    const url = validUrl();
    if (!url) return;
    setBaseUrl(url);
    onDone();
  };

  return (
    <form onSubmit={save} className="space-y-4">
      <div className="space-y-2">
        <Label htmlFor="api-base-url">API base URL</Label>
        <Input
          id="api-base-url"
          value={value}
          onChange={(event) => setValue(event.target.value)}
          placeholder="http://localhost:8000"
          className="font-mono"
          autoComplete="off"
        />
        {message ? (
          <p role="status" className={cn("text-sm", message.ok ? "text-allow" : "text-block")}>
            {message.text}
          </p>
        ) : null}
      </div>
      <div className="flex flex-wrap justify-end gap-2">
        <Button
          type="button"
          variant="ghost"
          onClick={() => {
            setBaseUrl("");
            onDone();
          }}
        >
          Use sample data
        </Button>
        <Button type="button" variant="outline" onClick={() => void test()} disabled={testing}>
          {testing ? "Testing…" : "Test connection"}
        </Button>
        <Button type="submit">Save</Button>
      </div>
    </form>
  );
}

export function AppHeader() {
  const [open, setOpen] = useState(false);
  const { isSample, ready } = useConnection();
  const auth = useAuth();

  return (
    <>
      <header className="sticky top-0 z-20 flex h-14 items-center gap-3 border-b bg-background/85 px-4 backdrop-blur-md">
        <SidebarTrigger />
        <span className="hidden text-sm text-muted-foreground md:block">
          VAJRA Security Operations Center
        </span>
        <div className="ml-auto flex items-center gap-2">
          <ConnectionStatus />
          {!isSample ? (
            <>
              <span
                data-testid="auth-status"
                className={cn(
                  "hidden rounded-full border bg-card px-3 py-1.5 text-xs font-medium sm:inline-flex",
                  auth.status === "authenticated" ? "text-allow" : "text-review",
                )}
              >
                {auth.status === "authenticated" ? "Authenticated" : "Sign-in required"}
              </span>
              {auth.status === "authenticated" ? (
                <Button variant="outline" size="sm" onClick={() => void auth.signOut()}>
                  Sign out
                </Button>
              ) : null}
            </>
          ) : null}
          <ThemeToggle />
          <Dialog open={open} onOpenChange={setOpen}>
            <DialogTrigger asChild>
              <Button variant="outline" size="sm">
                <Settings2 />
                <span className="hidden sm:inline">Backend</span>
                <span className="sr-only sm:hidden">Backend settings</span>
              </Button>
            </DialogTrigger>
            <DialogContent>
              <DialogHeader>
                <DialogTitle>Connect the Python backend</DialogTitle>
                <DialogDescription>
                  All security decisions come from your FastAPI service. This address is saved in
                  this browser only.
                </DialogDescription>
              </DialogHeader>
              <ConnectionForm onDone={() => setOpen(false)} />
            </DialogContent>
          </Dialog>
        </div>
      </header>
      {ready && isSample ? (
        <p className="border-b border-review/25 bg-review/8 px-4 py-2 text-center text-xs text-review">
          Preview mode: every figure and decision shown is example data, not the output of a live
          gateway.
        </p>
      ) : null}
    </>
  );
}
