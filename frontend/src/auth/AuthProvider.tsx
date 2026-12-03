import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ApiClient, ApiClientError } from "../api/client";
import type { ApiRole, Identity } from "../api/types";
import { AuthContext, type AuthContextValue } from "./context";
import { clearReasonDrafts } from "../utils/reasonDraft";
import { OidcError, type BrowserOidcAdapter, type OidcSignInOptions } from "./oidc";

const apiBaseUrl = (import.meta.env.VITE_API_BASE_URL ?? "").replace(/\/$/, "");

export function AuthProvider({ children, oidcAdapter }: { readonly children: React.ReactNode; readonly oidcAdapter?: BrowserOidcAdapter }) {
  const [identity, setIdentity] = useState<Identity | null>(null);
  const [token, setToken] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const developmentMode = (import.meta.env.VITE_AUTH_MODE ?? (import.meta.env.DEV ? "development" : "oidc")) === "development";

  const loginDevelopment = useCallback(async (role: ApiRole, subject: string): Promise<void> => {
    if (!developmentMode) { setError("Development authentication is unavailable in this environment."); return; }
    if (!subject.trim()) { setError("A development subject is required."); return; }
    const candidate = `development:${role}:${subject.trim()}`;
    setLoading(true);
    setError(null);
    try {
      const verified = await new ApiClient(apiBaseUrl, () => candidate).request<Identity>("/api/v1/identity");
      setToken(candidate);
      setIdentity(verified);
    } catch (reason: unknown) {
      setToken(null);
      setIdentity(null);
      setError(reason instanceof ApiClientError ? reason.message : "Authentication could not be completed.");
    } finally {
      setLoading(false);
    }
  }, [developmentMode]);

  // Shared by the sign-in click (the page leaves for the IdP) and the return from it (token exchange).
  const completeOidc = useCallback(async (obtain: () => Promise<string | null>): Promise<void> => {
    setLoading(true);
    setError(null);
    try {
      const candidate = await obtain();
      if (candidate === null) return;
      const verified = await new ApiClient(apiBaseUrl, () => candidate).request<Identity>("/api/v1/identity");
      setToken(candidate);
      setIdentity(verified);
    } catch (reason: unknown) {
      setToken(null);
      setIdentity(null);
      setError(reason instanceof ApiClientError || reason instanceof OidcError ? reason.message : "OIDC authentication could not be completed.");
    } finally {
      setLoading(false);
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

  const expire = useCallback(() => { setToken(null); setIdentity(null); setError("Your authentication is missing or has expired."); }, []);
  const logout = useCallback(async (): Promise<void> => {
    const current = token;
    let failure: string | null = null;
    setLoading(true);
    try {
      if (current) await new ApiClient(apiBaseUrl, () => current).request<void>("/api/v1/logout", { method: "POST" });
    } catch {
      failure = "Sign-out could not be confirmed by the server; the token stays valid until it expires.";
    }
    try {
      if (identity?.authentication.method === "oidc" && oidcAdapter) await oidcAdapter.endSession(identity);
    } catch {
      failure ??= "Sign-out could not be confirmed by the identity provider.";
    } finally {
      clearReasonDrafts();
      setToken(null);
      setIdentity(null);
      setError(failure);
      setLoading(false);
      window.location.hash = "/";
    }
  }, [identity, oidcAdapter, token]);
  const hasPermission = useCallback((permission: string) => identity?.permissions.includes(permission) ?? false, [identity]);
  const value = useMemo<AuthContextValue>(() => ({ authenticated: identity !== null && token !== null, identity, token, loading, error, developmentMode, oidcProviderName: oidcAdapter?.providerName ?? null, loginDevelopment, loginOidc, logout, expire, hasPermission }), [identity, token, loading, error, developmentMode, oidcAdapter?.providerName, loginDevelopment, loginOidc, logout, expire, hasPermission]);
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
