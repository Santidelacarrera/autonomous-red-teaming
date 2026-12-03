import React from "react";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import type { Identity } from "../api/types";
import { AuthProvider } from "./AuthProvider";
import { OidcError } from "./oidc";
import { useAuth } from "./useAuth";

const identity: Identity = { subject: "alice", issuer: "art-sim-development", roles: ["operator"], permissions: ["simulation:read", "simulation:create"], authentication: { method: "development", strength: "standard", authenticated_at: "2026-01-01T00:00:00Z", mfa_satisfied: false }, token_id: null, session_id: null };

function Harness() {
  const auth = useAuth();
  if (!auth.authenticated) return <button onClick={() => void auth.loginDevelopment("operator", "alice")}>Login</button>;
  return <><span>{auth.identity?.subject}</span><span>{String(auth.hasPermission("simulation:create"))}</span><button onClick={() => void auth.logout()}>Logout</button></>;
}

describe("AuthProvider", () => {
  afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

  it("protects the application until an identity is authenticated", () => {
    render(<App />);
    expect(screen.getByRole("heading", { name: "Command Center access" })).toBeInTheDocument();
  });

  it("keeps the development token in memory and clears identity on logout", async () => {
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(new Response(JSON.stringify(identity), { status: 200 }))
      .mockResolvedValueOnce(new Response(null, { status: 204 }));
    vi.stubGlobal("fetch", fetchMock);
    render(<AuthProvider><Harness /></AuthProvider>);
    fireEvent.click(screen.getByRole("button", { name: "Login" }));
    await waitFor(() => expect(screen.getByText("alice")).toBeInTheDocument());
    expect(screen.getByText("true")).toBeInTheDocument();
    expect(fetchMock.mock.calls[0]?.[1]).toEqual(expect.objectContaining({ headers: expect.objectContaining({ Authorization: "Bearer development:operator:alice" }) }));
    fireEvent.click(screen.getByRole("button", { name: "Logout" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Login" })).toBeInTheDocument());
  });

  it("signs out locally, still ends the OIDC session and reports it when the server cannot confirm logout", async () => {
    const oidcIdentity: Identity = { ...identity, authentication: { ...identity.authentication, method: "oidc" } };
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(new Response(JSON.stringify(oidcIdentity), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify({ error: { code: "X", message: "down", request_id: null } }), { status: 503 }));
    vi.stubGlobal("fetch", fetchMock);
    const adapter = { providerName: "Test IdP", authorizeWithPkce: vi.fn().mockResolvedValue("token"), endSession: vi.fn().mockResolvedValue(undefined) };
    function OidcHarness() {
      const auth = useAuth();
      if (!auth.authenticated) return <><button onClick={() => void auth.loginOidc()}>Login</button><p>{auth.error}</p></>;
      return <button onClick={() => void auth.logout()}>Logout</button>;
    }
    render(<AuthProvider oidcAdapter={adapter}><OidcHarness /></AuthProvider>);
    fireEvent.click(screen.getByRole("button", { name: "Login" }));
    fireEvent.click(await screen.findByRole("button", { name: "Logout" }));
    expect(await screen.findByText(/Sign-out could not be confirmed by the server; the token stays valid until it expires\./)).toBeInTheDocument();
    expect(adapter.endSession).toHaveBeenCalledOnce();
  });
});

describe("AuthProvider OIDC redirect handling", () => {
  afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

  function Probe({ stepUp = false }: { readonly stepUp?: boolean }) {
    const auth = useAuth();
    return <><span data-testid="state">{auth.authenticated ? `in:${auth.identity?.subject}` : `out:${auth.error ?? ""}`}</span><button onClick={() => void auth.loginOidc(stepUp ? { stepUp: true } : undefined)}>Go</button></>;
  }

  it("completes a pending redirect on load and verifies the token against /api/v1/identity", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify(identity), { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    const adapter = { providerName: "IdP", authorizeWithPkce: vi.fn(), completeRedirect: vi.fn().mockResolvedValue("access-token"), endSession: vi.fn() };
    render(<React.StrictMode><AuthProvider oidcAdapter={adapter}><Probe /></AuthProvider></React.StrictMode>);
    await waitFor(() => expect(screen.getByTestId("state")).toHaveTextContent("in:alice"));
    expect(adapter.completeRedirect).toHaveBeenCalledOnce();
    expect(fetchMock.mock.calls[0]?.[1]).toEqual(expect.objectContaining({ headers: expect.objectContaining({ Authorization: "Bearer access-token" }) }));
  });

  it("shows the adapter's safe error when the redirect cannot be completed", async () => {
    const adapter = { providerName: "IdP", authorizeWithPkce: vi.fn(), completeRedirect: vi.fn().mockRejectedValue(new OidcError("The identity token nonce does not match this sign-in request.")), endSession: vi.fn() };
    render(<AuthProvider oidcAdapter={adapter}><Probe /></AuthProvider>);
    await waitFor(() => expect(screen.getByTestId("state")).toHaveTextContent("nonce does not match"));
  });

  it("passes the step-up option to the adapter", async () => {
    const adapter = { providerName: "IdP", authorizeWithPkce: vi.fn(() => new Promise<string>(() => undefined)), completeRedirect: vi.fn().mockResolvedValue(null), endSession: vi.fn() };
    render(<AuthProvider oidcAdapter={adapter}><Probe stepUp /></AuthProvider>);
    fireEvent.click(screen.getByRole("button", { name: "Go" }));
    expect(adapter.authorizeWithPkce).toHaveBeenCalledWith({ stepUp: true });
  });
});
