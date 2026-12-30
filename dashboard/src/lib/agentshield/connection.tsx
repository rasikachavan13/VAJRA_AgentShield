import { useQuery } from "@tanstack/react-query";
import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from "react";

import { normalizeBaseUrl } from "./api";

const STORAGE_KEY = "agentshield.apiBaseUrl";
const DEFAULT_URL =
  normalizeBaseUrl(
    (import.meta.env["VITE_AGENTSHIELD_API_URL"] as string | undefined) ?? "",
  ) ?? "";

interface Connection {
  /** Empty string means sample-data mode. */
  baseUrl: string;
  ready: boolean;
  isSample: boolean;
  setBaseUrl: (url: string) => void;
}

const ConnectionContext = createContext<Connection | null>(null);

export function ConnectionProvider({ children }: { children: ReactNode }) {
  const [baseUrl, setUrl] = useState(DEFAULT_URL);
  const [ready, setReady] = useState(false);

  useEffect(() => {
    const stored = window.localStorage.getItem(STORAGE_KEY);
    if (stored !== null) setUrl(normalizeBaseUrl(stored) ?? DEFAULT_URL);
    setReady(true);
  }, []);

  const value = useMemo<Connection>(
    () => ({
      baseUrl,
      ready,
      isSample: baseUrl === "",
      setBaseUrl: (url) => {
        window.localStorage.setItem(STORAGE_KEY, url);
        setUrl(url);
      },
    }),
    [baseUrl, ready],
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
  load: (baseUrl: string) => Promise<T>,
  { pollMs = 10_000, enabled = true }: { pollMs?: number | false; enabled?: boolean } = {},
) {
  const { baseUrl, ready, isSample } = useConnection();
  return useQuery({
    queryKey: ["agentshield", key, baseUrl],
    queryFn: () => load(baseUrl),
    enabled: ready && enabled,
    refetchInterval: isSample ? false : pollMs,
    retry: 1,
  });
}
