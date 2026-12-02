import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import type { Identity } from "./api/types";
import { makeIdentity, makeRun } from "./test/fixtures";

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

describe("App data loading races", () => {
  const operator = () => makeIdentity("operator", ["simulation:read", "simulation:approve", "simulation:reject"]);
  /** Fetch stub whose requests for `/simulations?...` and `/simulations/<id>...` stay pending until the test resolves them. */
  function deferredApi(identity: Identity) {
    const pending: Array<{ url: string; resolve: (body: unknown) => void }> = [];
    const calls: string[] = [];
    vi.stubGlobal("fetch", vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      calls.push(`${init?.method ?? "GET"} ${url}`);
      if (url.includes("/api/v1/identity")) return Promise.resolve(json(identity));
      if (url.includes("/health")) return Promise.resolve(json({ status: "ok" }));
      return new Promise<Response>((resolve) => { pending.push({ url, resolve: (body) => resolve(json(body)) }); });
    }));
    return { pending, calls, take: (fragment: string) => { const hit = pending.find((p) => p.url.includes(fragment)); if (!hit) throw new Error(`no pending ${fragment}`); pending.splice(pending.indexOf(hit), 1); return hit; } };
  }
  const page = (scenario: string, offset = 0, count = 1) => ({ items: Array.from({ length: count }, (_, i) => makeRun({ run_id: `abcdef12-0000-4000-8000-${String(offset + i).padStart(12, "0")}`, scenario_id: scenario })), limit: 20, offset });

  it("shows the newest filter's data when list responses arrive out of order", async () => {
    const api = deferredApi(operator());
    window.location.hash = "/simulations";
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: "Sign in to development" }));
    await screen.findByRole("navigation");
    await waitFor(() => expect(api.pending.some((p) => p.url.includes("offset=0"))).toBe(true));
    const initial = api.take("offset=0");
    fireEvent.change(screen.getByLabelText("Status"), { target: { value: "running" } });
    await waitFor(() => expect(api.pending.some((p) => p.url.includes("status=running"))).toBe(true));
    fireEvent.change(screen.getByLabelText("Status"), { target: { value: "failed" } });
    await waitFor(() => expect(api.pending.some((p) => p.url.includes("status=failed"))).toBe(true));
    const running = api.take("status=running");
    const failed = api.take("status=failed");
    await act(async () => { failed.resolve(page("scenario-failed")); await Promise.resolve(); });
    await screen.findByText("scenario-failed");
    await act(async () => { running.resolve(page("scenario-running")); initial.resolve(page("scenario-initial")); await Promise.resolve(); });
    expect(screen.getByText("scenario-failed")).toBeInTheDocument();
    expect(screen.queryByText("scenario-running")).toBeNull();
    expect(screen.queryByText("scenario-initial")).toBeNull();
  });

  it("issues exactly one list request per Next click", async () => {
    const api = deferredApi(operator());
    window.location.hash = "/simulations";
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: "Sign in to development" }));
    await screen.findByRole("navigation");
    await waitFor(() => expect(api.pending.length).toBe(1));
    await act(async () => { api.take("offset=0").resolve(page("first", 0, 20)); await Promise.resolve(); });
    await screen.findAllByText("first");
    const listCalls = () => api.calls.filter((c) => c.includes("/api/v1/simulations?")).length;
    expect(listCalls()).toBe(1);
    fireEvent.click(screen.getByRole("button", { name: "Next" }));
    await waitFor(() => expect(api.pending.some((p) => p.url.includes("offset=20"))).toBe(true));
    await act(async () => { api.take("offset=20").resolve(page("second", 20, 20)); await Promise.resolve(); });
    await screen.findAllByText("second");
    await act(async () => { await new Promise((resolve) => setTimeout(resolve, 20)); });
    expect(listCalls()).toBe(2);
    expect(api.pending).toHaveLength(0);
  });

  it("does not let run A's late response or review leak into run B after navigating", async () => {
    const idA = "aaaaaaaa-0000-4000-8000-000000000001";
    const idB = "bbbbbbbb-0000-4000-8000-000000000002";
    const api = deferredApi(operator());
    window.location.hash = `/simulations/${idA}`;
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: "Sign in to development" }));
    await screen.findByRole("navigation");
    await waitFor(() => expect(api.pending.some((p) => p.url.endsWith(`/simulations/${idA}`))).toBe(true));
    const lateA = api.take(`/simulations/${idA}`);
    act(() => { window.location.hash = `/simulations/${idB}`; });
    await waitFor(() => expect(api.pending.some((p) => p.url.endsWith(`/simulations/${idB}`))).toBe(true));
    const waiting = (id: string, scenario: string) => makeRun({ run_id: id, scenario_id: scenario, status: "waiting_approval", review_ready: true });
    await act(async () => { api.take(`/simulations/${idB}`).resolve(waiting(idB, "scenario-b")); await Promise.resolve(); });
    await act(async () => { lateA.resolve(waiting(idA, "scenario-a")); await Promise.resolve(); });
    expect(screen.getByText(idB)).toBeInTheDocument();
    expect(screen.queryByText(idA)).toBeNull();
    fireEvent.click(screen.getByRole("tab", { name: "Approval" }));
    await waitFor(() => expect(api.pending.some((p) => p.url.endsWith(`/simulations/${idB}/review`))).toBe(true));
    expect(api.pending.some((p) => p.url.includes(idA))).toBe(false);
    await act(async () => { api.take(`/simulations/${idB}/review`).resolve({ ...reviewFor(idB) }); await Promise.resolve(); });
    fireEvent.change(await screen.findByRole("textbox", { name: "Cybersecurity review rationale" }), { target: { value: "Reviewed by the owner." } });
    fireEvent.click(screen.getByRole("button", { name: "Approve simulated workflow" }));
    await waitFor(() => expect(api.calls).toContain(`POST /api/v1/simulations/${idB}/approval`));
    expect(api.calls.some((c) => c.includes(`${idA}/approval`))).toBe(false);
  });

describe("App resilience", () => {
  it("does not apply the list page's status filter to the dashboard", async () => {
    const fetchMock = stubApi(makeIdentity("viewer", ["simulation:read"]));
    window.location.hash = "/simulations";
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: "Sign in to development" }));
    await screen.findByRole("navigation");
    fireEvent.change(await screen.findByLabelText("Status"), { target: { value: "failed" } });
    await waitFor(() => expect(fetchMock.mock.calls.some(([url]) => String(url).includes("status=failed"))).toBe(true));
    const before = fetchMock.mock.calls.length;
    act(() => { window.location.hash = "/"; });
    await waitFor(() => expect(fetchMock.mock.calls.length).toBeGreaterThan(before));
    const dashboardCalls = fetchMock.mock.calls.slice(before).map(([url]) => String(url)).filter((url) => url.includes("/api/v1/simulations?"));
    expect(dashboardCalls.length).toBeGreaterThan(0);
    expect(dashboardCalls.every((url) => !url.includes("status="))).toBe(true);
  });
});
});

function reviewFor(runId: string) {
  return {
    run_id: runId, generated_at: "2026-01-01T00:00:00Z", risk: { score: 70 },
    remediation: { action: "restrict_trust", relationship_type: "assumes_role", reason: "r", expected_risk_reduction: 70 },
    remediation_artifact: { remediation_kind: "aws_iam_policy", file_path: "candidate.json", content: "{}", summary: "Review-only.", idempotency_key: "a".repeat(64), content_sha256: "b".repeat(64) },
    verification_preview: { status: "verified", paths_removed: 1, remaining_paths: 0, risk_before: 70, risk_after: 0, risk_reduction: 70 },
    automated_preapproval: { status: "recommended_for_human_approval", evaluated_at: "2026-01-01T00:00:00Z", checks: {}, summary: "ok", requires_human_approval: true },
  };
}
