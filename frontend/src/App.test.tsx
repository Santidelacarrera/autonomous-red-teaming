import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import type { Identity } from "./api/types";
import { makeIdentity } from "./test/fixtures";

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

function stubApi(identity: Identity) {
  const fetchMock = vi.fn((input: RequestInfo | URL) => {
    const url = String(input);
    if (url.includes("/api/v1/identity")) return Promise.resolve(json(identity));
    if (url.includes("/health")) return Promise.resolve(json({ status: "ok" }));
    if (url.includes("/api/v1/simulations")) return Promise.resolve(json({ items: [], limit: 20, offset: 0 }));
    return Promise.resolve(json({ error: { code: "NOT_FOUND", message: "nope", request_id: null } }, 404));
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

async function signIn(identity: Identity, hash = "/") {
  stubApi(identity);
  window.location.hash = hash;
  render(<App />);
  fireEvent.click(screen.getByRole("button", { name: "Sign in to development" }));
  await screen.findByRole("navigation");
}

beforeEach(() => { window.location.hash = ""; });
afterEach(() => { cleanup(); vi.unstubAllGlobals(); window.location.hash = ""; });

describe("App routing and access control", () => {
  it("shows only the login page, even on a protected route, until authenticated", () => {
    stubApi(makeIdentity("admin", ["security:admin"]));
    window.location.hash = "/security";
    render(<App />);
    expect(screen.getByRole("heading", { name: "Command Center access" })).toBeInTheDocument();
    expect(screen.queryByRole("navigation")).not.toBeInTheDocument();
    expect(screen.queryByText(/Security/)).not.toBeInTheDocument();
  });

  it("returns to the login page after the API rejects the token with 401", async () => {
    const identity = makeIdentity("viewer", ["simulation:read"]);
    const fetchMock = stubApi(identity);
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: "Sign in to development" }));
    await screen.findByRole("navigation");
    fetchMock.mockImplementation(() => Promise.resolve(json({ error: { code: "AUTHENTICATION_REQUIRED", message: "expired", request_id: "r1" } }, 401)));
    fireEvent.click(screen.getByRole("button", { name: /^Simulations$/ }));
    expect(await screen.findByRole("heading", { name: "Command Center access" })).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent(/missing or has expired/);
  });

  it("hides operator and admin navigation and the create action from a viewer", async () => {
    await signIn(makeIdentity("viewer", ["simulation:read"]));
    for (const name of [/Security$/, /Priorities$/, /Mesh defense$/, /Governance$/]) expect(screen.queryByRole("button", { name })).not.toBeInTheDocument();
    // Only the sidebar entry remains; the hero call-to-action is gone.
    expect(screen.getAllByRole("button", { name: /New simulation/ })).toHaveLength(1);
  });

  it("denies a forbidden route typed directly in the URL", async () => {
    await signIn(makeIdentity("viewer", ["simulation:read"]), "/security");
    expect(await screen.findByRole("alert")).toHaveTextContent(/do not have permission/);
    expect(screen.queryByText("Security posture")).not.toBeInTheDocument();
  });

  it("denies the new-simulation form without simulation:create", async () => {
    await signIn(makeIdentity("viewer", ["simulation:read"]), "/new-simulation");
    expect(await screen.findByRole("alert")).toHaveTextContent(/do not have permission/);
  });

  it("shows the privileged navigation and create action to an authorised operator", async () => {
    await signIn(makeIdentity("operator", ["simulation:read", "simulation:create", "mesh:read", "inventory:read"]));
    expect(screen.getByRole("button", { name: /Mesh defense$/ })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Priorities$/ })).toBeInTheDocument();
    expect(screen.getAllByRole("button", { name: /New simulation/ })).toHaveLength(2);
    expect(screen.queryByRole("button", { name: /Security$/ })).not.toBeInTheDocument();
  });

  it("falls back to the command center for an unknown route", async () => {
    await signIn(makeIdentity("viewer", ["simulation:read"]), "/definitely-not-a-route");
    expect(await screen.findByText("Defensive simulation visibility.")).toBeInTheDocument();
  });

  it("falls back to the command center for a malformed run id", async () => {
    await signIn(makeIdentity("viewer", ["simulation:read"]), "/simulations/not-a-uuid");
    expect(await screen.findByText("Defensive simulation visibility.")).toBeInTheDocument();
  });

  it("follows navigation clicks through the hash route", async () => {
    await signIn(makeIdentity("viewer", ["simulation:read"]));
    fireEvent.click(screen.getByRole("button", { name: /^Simulations$/ }));
    await waitFor(() => expect(window.location.hash).toBe("#/simulations"));
  });
});
