import { useQueryClient } from "@tanstack/react-query";
import { InMemoryWebStorage, type User, UserManager, WebStorageStateStore } from "oidc-client-ts";
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";

export const AUTH_REQUIRED_EVENT = "agentshield:auth-required";

type AuthStatus = "loading" | "unconfigured" | "anonymous" | "authenticated" | "error";

interface AuthContextValue {
  status: AuthStatus;
  configured: boolean;
  accessToken: string | null;
  error: string | null;
  signIn: () => Promise<void>;
  signOut: () => Promise<void>;
}

const authority = (import.meta.env["VITE_OIDC_AUTHORITY"] as string | undefined)?.trim() ?? "";
const clientId = (import.meta.env["VITE_OIDC_CLIENT_ID"] as string | undefined)?.trim() ?? "";
const scope = (import.meta.env["VITE_OIDC_SCOPE"] as string | undefined)?.trim() ?? "";
const resource = (import.meta.env["VITE_OIDC_RESOURCE"] as string | undefined)?.trim();
const configured = Boolean(authority && clientId && scope);

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient();
  const managerRef = useRef<UserManager | null>(null);
  const initializationRef = useRef<Promise<User | null> | null>(null);
  const [status, setStatus] = useState<AuthStatus>("loading");
  const [accessToken, setAccessToken] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const clearAuthentication = useCallback(
    async (message: string | null) => {
      try {
        const manager = managerRef.current;
        if (manager) await manager.removeUser();
      } catch {
        setAccessToken(null);
        setError("The local sign-in state could not be cleared. Reload the dashboard.");
        setStatus("error");
        queryClient.clear();
        return;
      }
      setAccessToken(null);
      setError(message);
      setStatus("anonymous");
      queryClient.clear();
    },
    [queryClient],
  );

  useEffect(() => {
    if (!configured) {
      setStatus("unconfigured");
      return;
    }

    let active = true;
    let manager = managerRef.current;
    if (!manager) {
      try {
        manager = new UserManager({
          authority,
          client_id: clientId,
          redirect_uri: `${window.location.origin}/`,
          response_type: "code",
          scope,
          automaticSilentRenew: false,
          stateStore: new WebStorageStateStore({ store: window.sessionStorage }),
          userStore: new WebStorageStateStore({ store: new InMemoryWebStorage() }),
          ...(resource ? { extraQueryParams: { resource } } : {}),
        });
      } catch {
        setStatus("error");
        setError("OIDC configuration is invalid. Check the configured authority and client ID.");
        return;
      }
    }
    managerRef.current = manager;

    const onAccessTokenExpired = () => {
      void clearAuthentication("Your session expired. Sign in again to continue.");
    };
    const onAuthRequired = () => {
      void clearAuthentication("Your session expired. Sign in again to continue.");
    };
    manager.events.addAccessTokenExpired(onAccessTokenExpired);
    window.addEventListener(AUTH_REQUIRED_EVENT, onAuthRequired);

    const initialize = async () => {
      try {
        const currentUrl = new URL(window.location.href);
        const isCallback =
          currentUrl.searchParams.has("state") &&
          (currentUrl.searchParams.has("code") || currentUrl.searchParams.has("error"));
        if (!initializationRef.current) {
          initializationRef.current = isCallback
            ? manager.signinRedirectCallback(currentUrl.href)
            : manager.getUser();
        }
        const user = await initializationRef.current;
        if (isCallback) {
          window.history.replaceState({}, document.title, currentUrl.pathname);
        }
        if (!active) return;
        if (user?.access_token && !user.expired) {
          setAccessToken(user.access_token);
          setStatus("authenticated");
          setError(null);
          if (isCallback) {
            await queryClient.invalidateQueries({ queryKey: ["agentshield"] });
          }
        } else {
          if (user) await manager.removeUser();
          setStatus("anonymous");
        }
      } catch {
        if (active) {
          setAccessToken(null);
          setStatus("error");
          setError("Sign-in could not be completed. Check the OIDC configuration and try again.");
        }
      }
    };
    void initialize();

    return () => {
      active = false;
      manager.events.removeAccessTokenExpired(onAccessTokenExpired);
      window.removeEventListener(AUTH_REQUIRED_EVENT, onAuthRequired);
    };
  }, [clearAuthentication, queryClient]);

  const signIn = useCallback(async () => {
    const manager = managerRef.current;
    if (!manager) {
      setStatus("error");
      setError("OIDC sign-in is not configured for this deployment.");
      return;
    }
    try {
      setError(null);
      await manager.signinRedirect();
    } catch {
      setStatus("error");
      setError("Could not start sign-in. Check the OIDC configuration and try again.");
    }
  }, []);

  const signOut = useCallback(async () => {
    await clearAuthentication(null);
  }, [clearAuthentication]);

  const value = useMemo<AuthContextValue>(
    () => ({
      status,
      configured,
      accessToken,
      error,
      signIn,
      signOut,
    }),
    [accessToken, error, signIn, signOut, status],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const context = useContext(AuthContext);
  if (!context) throw new Error("useAuth must be used inside AuthProvider");
  return context;
}
