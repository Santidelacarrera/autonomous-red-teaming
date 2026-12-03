import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Identity } from "../api/types";
import { DashboardPage } from "../pages/DashboardPage";
import { SimulationDetailPage } from "../pages/SimulationDetailPage";
import type { SimulationApi } from "../api/simulations";
import { AppShell } from "./AppShell";

function identity(role: "viewer" | "admin", permissions: string[]): Identity {
  return { subject: `${role}-user`, issuer: "test", roles: [role], permissions, authentication: { method: "development", strength: "standard", authenticated_at: "2026-01-01T00:00:00Z", mfa_satisfied: false }, token_id: null, session_id: null };
}

describe("permission-aware UI", () => {
  afterEach(cleanup);

  it("hides simulation creation when the verified identity lacks permission", () => {
    render(<DashboardPage page={{ items: [], limit: 20, offset: 0 }} loading={false} error={null} onSelect={vi.fn()} onViewAll={vi.fn()} onCreate={vi.fn()} canCreate={false} />);
    expect(screen.queryByRole("button", { name: /New simulation/ })).not.toBeInTheDocument();
  });

  it("shows the security route only to identities with security admin permission", () => {
    const { rerender } = render(<AppShell view="dashboard" apiStatus="online" lastRequestId={null} onNavigate={vi.fn()} identity={identity("viewer", ["simulation:read"])} onLogout={vi.fn()}><span>content</span></AppShell>);
    expect(screen.queryByRole("button", { name: /Security$/ })).not.toBeInTheDocument();
    rerender(<AppShell view="dashboard" apiStatus="online" lastRequestId={null} onNavigate={vi.fn()} identity={identity("admin", ["simulation:read", "security:admin"])} onLogout={vi.fn()}><span>content</span></AppShell>);
    expect(screen.getByRole("button", { name: /Security$/ })).toBeInTheDocument();
  });

  it("shows a platform_admin (simulation:read only) just the tabs it can read", async () => {
    const permissions = ["simulation:read", "compliance:read"];
    const run = { run_id: "12345678-1234-4234-9234-123456789abc", status: "succeeded", scenario_id: "s", created_by: "p", created_at: "2026-01-01T00:00:00Z", updated_at: "2026-01-01T00:00:00Z", graph_version: "g", workflow_version: "w", verification_status: "verified", artifacts: [], error_code: null, cancellation_requested: false };
    const api = { get: vi.fn().mockResolvedValue(run), risk: vi.fn(), events: vi.fn(), result: vi.fn(), review: vi.fn() } as unknown as SimulationApi;
    render(<SimulationDetailPage api={api} runId={run.run_id} canApprove={false} canReadRisk={false} canRead={(permission) => permissions.includes(permission)} onBack={vi.fn()} />);
    await screen.findByText(run.run_id);
    expect(screen.getAllByRole("tab").map((tab) => tab.textContent)).toEqual(["Overview"]);
  });

  it("offers every result tab to a role holding the read permissions", async () => {
    const run = { run_id: "12345678-1234-4234-9234-123456789abc", status: "succeeded", scenario_id: "s", created_by: "p", created_at: "2026-01-01T00:00:00Z", updated_at: "2026-01-01T00:00:00Z", graph_version: "g", workflow_version: "w", verification_status: "verified", artifacts: [], error_code: null, cancellation_requested: false };
    const api = { get: vi.fn().mockResolvedValue(run), risk: vi.fn().mockResolvedValue({ risk_before: null, risk_after: null, risk_delta: null }), events: vi.fn(), result: vi.fn(), review: vi.fn() } as unknown as SimulationApi;
    render(<SimulationDetailPage api={api} runId={run.run_id} canApprove={false} canRead={() => true} onBack={vi.fn()} />);
    await screen.findByText(run.run_id);
    expect(screen.getAllByRole("tab")).toHaveLength(9);
  });
});
