import { useQuery } from "@tanstack/react-query";
import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from "react";

import { useAuth } from "./auth";
import { normalizeBaseUrl } from "./api";

const STORAGE_KEY = "agentshield.apiBaseUrl";
const DEFAULT_URL =
  normalizeBaseUrl((import.meta.env["VITE_AGENTSHIELD_API_URL"] as string | undefined) ?? "") ?? "";

interface Connection {
  /** Empty string means no configured live backend. */
  baseUrl: string;
  ready: boolean;
  isSample: boolean;
  isTrustedBackend: boolean;
  setBaseUrl: (url: string) => void;
}

const ConnectionContext = createContext<Connection | null>(null);
const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "::1"]);

function trustsBackendUrl(baseUrl: string): boolean {
  if (!baseUrl) return false;
  try {
    const target = new URL(baseUrl);
    if (DEFAULT_URL) return target.origin === new URL(DEFAULT_URL).origin;
    if (!import.meta.env.DEV || typeof window === "undefined") return false;
    return (
      (LOOPBACK_HOSTS.has(target.hostname) && LOOPBACK_HOSTS.has(window.location.hostname)) ||
      target.hostname === window.location.hostname
    );
  } catch {
    return false;
  }
}

export function ConnectionProvider({ children }: { children: ReactNode }) {
  const [baseUrl, setUrl] = useState(DEFAULT_URL);
  const [isSample, setIsSample] = useState(!DEFAULT_URL && !import.meta.env.PROD);
  const [ready, setReady] = useState(false);

  useEffect(() => {
    const stored = window.localStorage.getItem(STORAGE_KEY);
    if (stored === "") {
      setUrl("");
      setIsSample(true);
    } else if (stored !== null) {
      setUrl(normalizeBaseUrl(stored) ?? DEFAULT_URL);
      setIsSample(false);
    } else {
      setUrl(DEFAULT_URL);
      setIsSample(!DEFAULT_URL && !import.meta.env.PROD);
    }
    setReady(true);
  }, []);

  const value = useMemo<Connection>(
    () => ({
      baseUrl,
      ready,
      isSample,
      isTrustedBackend: trustsBackendUrl(baseUrl),
      setBaseUrl: (url) => {
        window.localStorage.setItem(STORAGE_KEY, url);
        setUrl(url);
        setIsSample(url === "");
      },
    }),
    [baseUrl, isSample, ready],
  );

  return <ConnectionContext.Provider value={value}>{children}</ConnectionContext.Provider>;
}

export function useConnection() {
  const context = useContext(ConnectionContext);
  if (!context) throw new Error("useConnection must be used inside ConnectionProvider");
  return context;
}

/** Reads from the configured source. Polls only when connected to a backend. */
export function useShieldQuery<T>(
  key: string,
  load: (baseUrl: string, accessToken?: string) => Promise<T>,
  { pollMs = 10_000, enabled = true }: { pollMs?: number | false; enabled?: boolean } = {},
) {
  const { baseUrl, ready, isSample, isTrustedBackend } = useConnection();
  const { accessToken } = useAuth();
  return useQuery({
    queryKey: ["agentshield", key, baseUrl],
    queryFn: () => load(baseUrl, accessToken ?? undefined),
    enabled: ready && enabled && (isSample || isTrustedBackend),
    refetchInterval: isSample ? false : pollMs,
    retry: 1,
  });
}
