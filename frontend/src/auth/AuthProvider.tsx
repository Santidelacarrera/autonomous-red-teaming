import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ApiClient, ApiClientError } from "../api/client";
import type { ApiRole, Identity } from "../api/types";
import { AuthContext, type AuthContextValue } from "./context";
import { clearReasonDrafts } from "../utils/reasonDraft";
import { OidcError, type BrowserOidcAdapter, type OidcSignInOptions } from "./oidc";
import { tokenExpiry } from "./tokenExpiry";

const apiBaseUrl = (import.meta.env.VITE_API_BASE_URL ?? "").replace(/\/$/, "");

export function AuthProvider({ children, oidcAdapter }: { readonly children: React.ReactNode; readonly oidcAdapter?: BrowserOidcAdapter }) {
  const [identity, setIdentity] = useState<Identity | null>(null);
  const [token, setToken] = useState<string | null>(null);
  const activeToken = useRef<string | null>(null);
  const authenticationAttempt = useRef(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const developmentMode = (import.meta.env.VITE_AUTH_MODE ?? (import.meta.env.DEV ? "development" : "oidc")) === "development";

  const loginDevelopment = useCallback(async (role: ApiRole, subject: string): Promise<void> => {
    if (!developmentMode) { setError("Development authentication is unavailable in this environment."); return; }
    if (!subject.trim()) { setError("A development subject is required."); return; }
    const candidate = `development:${role}:${subject.trim()}`;
    const attempt = ++authenticationAttempt.current;
    setLoading(true);
    setError(null);
    try {
      const verified = await new ApiClient(apiBaseUrl, () => candidate).request<Identity>("/api/v1/identity");
      if (attempt !== authenticationAttempt.current) return;
      activeToken.current = candidate;
      setToken(candidate);
      setIdentity(verified);
    } catch (reason: unknown) {
      if (attempt !== authenticationAttempt.current) return;
      activeToken.current = null;
      setToken(null);
      setIdentity(null);
      setError(reason instanceof ApiClientError ? reason.message : "Authentication could not be completed.");
    } finally {
      if (attempt === authenticationAttempt.current) setLoading(false);
    }
  }, [developmentMode]);

  // Shared by the sign-in click (the page leaves for the IdP) and the return from it (token exchange).
  const completeOidc = useCallback(async (obtain: () => Promise<string | null>): Promise<void> => {
    const attempt = ++authenticationAttempt.current;
    setLoading(true);
    setError(null);
    try {
      const candidate = await obtain();
      if (candidate === null || attempt !== authenticationAttempt.current) return;
      const verified = await new ApiClient(apiBaseUrl, () => candidate).request<Identity>("/api/v1/identity");
      if (attempt !== authenticationAttempt.current) return;
      activeToken.current = candidate;
      setToken(candidate);
      setIdentity(verified);
    } catch (reason: unknown) {
      if (attempt !== authenticationAttempt.current) return;
      activeToken.current = null;
      setToken(null);
      setIdentity(null);
      setError(reason instanceof ApiClientError || reason instanceof OidcError ? reason.message : "OIDC authentication could not be completed.");
    } finally {
      if (attempt === authenticationAttempt.current) setLoading(false);
    }
  }, []);

  const loginOidc = useCallback(async (options?: OidcSignInOptions): Promise<void> => {
    if (!oidcAdapter) { setError("The deployment has not configured its OIDC PKCE adapter."); return; }
    await completeOidc(() => oidcAdapter.authorizeWithPkce(options));
  }, [oidcAdapter, completeOidc]);

  // A ref (not cleanup) guards StrictMode's double effect: an authorization code can be exchanged only once.
  const redirectHandled = useRef(false);
  useEffect(() => {
    if (!oidcAdapter?.completeRedirect || redirectHandled.current) return;
    redirectHandled.current = true;
    const complete = oidcAdapter.completeRedirect.bind(oidcAdapter);
    void Promise.resolve().then(() => completeOidc(complete));
  }, [oidcAdapter, completeOidc]);

  const expire = useCallback(() => {
    // A delayed 401 or timer from an older credential must not clear a newer login.
    if (activeToken.current !== token) return;
    activeToken.current = null;
    setToken(null); setIdentity(null); setError("Your authentication is missing or has expired.");
  }, [token]);
  useEffect(() => {
    if (identity?.authentication.method !== "oidc") return;
    const expiry = tokenExpiry(token);
    if (expiry === null) return; // Opaque tokens remain subject to the API's 401 handling.
    let timer: ReturnType<typeof globalThis.setTimeout>;
    const check = () => {
      globalThis.clearTimeout(timer);
      const remaining = expiry - Date.now();
      if (remaining <= 0) expire();
      else timer = globalThis.setTimeout(check, Math.min(remaining, 60_000));
    };
    timer = globalThis.setTimeout(check, Math.max(0, Math.min(expiry - Date.now(), 60_000)));
    window.addEventListener("focus", check);
    document.addEventListener("visibilitychange", check);
    return () => {
      globalThis.clearTimeout(timer);
      window.removeEventListener("focus", check);
      document.removeEventListener("visibilitychange", check);
    };
  }, [token, identity?.authentication.method, expire]);
  const logout = useCallback(async (): Promise<void> => {
    const attempt = ++authenticationAttempt.current;
    const current = token;
    let failure: string | null = null;
    setLoading(true);
    try {
      if (current) await new ApiClient(apiBaseUrl, () => current).request<void>("/api/v1/logout", { method: "POST" });
    } catch {
      failure = "Sign-out could not be confirmed by the server; the token stays valid until it expires.";
    }
    try {
      if (attempt !== authenticationAttempt.current) return;
      if (identity?.authentication.method === "oidc" && oidcAdapter) await oidcAdapter.endSession(identity);
    } catch {
      failure ??= "Sign-out could not be confirmed by the identity provider.";
    } finally {
      if (attempt === authenticationAttempt.current) {
        clearReasonDrafts();
        activeToken.current = null;
        setToken(null);
        setIdentity(null);
        setError(failure);
        setLoading(false);
        window.location.hash = "/";
      }
    }
  }, [identity, oidcAdapter, token]);
  const hasPermission = useCallback((permission: string) => identity?.permissions.includes(permission) ?? false, [identity]);
  const value = useMemo<AuthContextValue>(() => ({ authenticated: identity !== null && token !== null, identity, token, loading, error, developmentMode, oidcProviderName: oidcAdapter?.providerName ?? null, loginDevelopment, loginOidc, logout, expire, hasPermission }), [identity, token, loading, error, developmentMode, oidcAdapter?.providerName, loginDevelopment, loginOidc, logout, expire, hasPermission]);
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
