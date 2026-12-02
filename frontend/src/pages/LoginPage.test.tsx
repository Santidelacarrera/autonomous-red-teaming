import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AuthContext, type AuthContextValue } from "../auth/context";
import { LoginPage } from "./LoginPage";

function renderLogin(over: Partial<AuthContextValue> = {}) {
  const value: AuthContextValue = {
    authenticated: false, identity: null, token: null, loading: false, error: null, developmentMode: true, oidcProviderName: null,
    loginDevelopment: vi.fn(() => Promise.resolve()), loginOidc: vi.fn(() => Promise.resolve()), logout: vi.fn(() => Promise.resolve()),
    expire: vi.fn(), hasPermission: () => false, ...over,
  };
  render(<AuthContext.Provider value={value}><LoginPage /></AuthContext.Provider>);
  return value;
}

afterEach(cleanup);

describe("LoginPage", () => {
  it("signs in to development with the chosen role and subject", () => {
    const auth = renderLogin();
    expect(screen.getByRole("heading", { name: "Command Center access" })).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Role"), { target: { value: "viewer" } });
    fireEvent.change(screen.getByLabelText("Subject"), { target: { value: "bob" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in to development" }));
    expect(auth.loginDevelopment).toHaveBeenCalledWith("viewer", "bob");
  });

  it("shows the authentication error and disables the button while loading", () => {
    renderLogin({ error: "Invalid credentials", loading: true });
    expect(screen.getByRole("alert")).toHaveTextContent("Invalid credentials");
    expect(screen.getByRole("button", { name: "Authenticating…" })).toBeDisabled();
  });

  it("uses the OIDC provider in production mode", () => {
    const auth = renderLogin({ developmentMode: false, oidcProviderName: "Acme SSO" });
    expect(screen.queryByLabelText("Subject")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Continue with Acme SSO" }));
    expect(auth.loginOidc).toHaveBeenCalledOnce();
  });

  it("refuses to sign in when no OIDC adapter is configured", () => {
    renderLogin({ developmentMode: false });
    expect(screen.getByRole("button", { name: "OIDC adapter not configured" })).toBeDisabled();
  });
});
