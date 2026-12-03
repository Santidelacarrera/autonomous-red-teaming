import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { ApiClientError } from "../api/client";
import type { SimulationApi } from "../api/simulations";
import type { MeshIncident } from "../api/types";
import { MeshPage } from "./MeshPage";

const incident = (rule: string): MeshIncident => ({
  incident_id: "11111111-1111-1111-1111-111111111111", organization_id: "org-a", state: "AWAITING_APPROVAL",
  finding: { rule_id: rule, asset_id: "lab-1", certainty: "confirmed", evidence_ref: "abc" }, analysis: null,
  artifact: { sha256: "a".repeat(64), risk: 2, reversible: true, environment: "lab", rationale: "x", changes: [] },
  validation: null, execution: null, verifications: [], history: [["AWAITING_APPROVAL", "human_approval_required"]],
});
const down = () => Promise.reject(new ApiClientError("busy", 503, "UNAVAILABLE", null));
const catalog = () => Promise.reject(new Error("n/a"));
const asApi = (value: object) => ({ attackCatalog: catalog, ...value }) as unknown as SimulationApi;

afterEach(cleanup);

describe("MeshPage reload", () => {
  it("keeps the incidents when only the audit or status call fails", async () => {
    const api = asApi({ meshIncidents: () => Promise.resolve({ incidents: [incident("LAB-TLS")], total: 1 }), meshAudit: down, meshStatus: down });
    render(<MeshPage api={api} canOperate={false} />);
    expect(await screen.findByRole("button", { name: "LAB-TLS" })).toBeInTheDocument();
    expect(screen.getByText(/audit chain or scope status could not be loaded/)).toBeInTheDocument();
  });

  it("shows the error when the incident list itself fails", async () => {
    const api = asApi({ meshIncidents: down, meshAudit: () => Promise.resolve({ intact: true, total: 0, events: [] }), meshStatus: () => Promise.resolve({ configured: false, data_source: "lab-fixture", policy: null }) });
    render(<MeshPage api={api} canOperate={false} />);
    expect(await screen.findByRole("alert")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "LAB-TLS" })).toBeNull();
  });

  it("offers step-up only after the server answers MFA_REQUIRED", async () => {
    const api = asApi({
      meshIncidents: () => Promise.resolve({ incidents: [incident("LAB-TLS")], total: 1 }),
      meshAudit: () => Promise.resolve({ intact: true, total: 0, events: [] }),
      meshStatus: () => Promise.resolve({ configured: false, data_source: "lab-fixture", policy: null }),
      meshApprove: () => Promise.reject(new ApiClientError("mfa", 403, "MFA_REQUIRED", null)),
    });
    render(<MeshPage api={api} canOperate onStepUp={() => undefined} />);
    fireEvent.click(await screen.findByRole("button", { name: "LAB-TLS" }));
    expect(screen.queryByRole("button", { name: "Sign in again with MFA" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: /Approve this exact patch/ }));
    expect(await screen.findByRole("button", { name: "Sign in again with MFA" })).toBeInTheDocument();
  });

  it("lets only the latest reload update the page", async () => {
    let resolveOld: (value: { incidents: MeshIncident[]; total: number }) => void = () => undefined;
    const ok = { meshAudit: () => Promise.resolve({ intact: true, total: 1, events: [] }), meshStatus: () => Promise.resolve({ configured: false, data_source: "lab-fixture", policy: null }) };
    const oldApi = asApi({ ...ok, meshIncidents: () => new Promise((resolve) => { resolveOld = resolve; }) });
    const newApi = asApi({ ...ok, meshIncidents: () => Promise.resolve({ incidents: [incident("NEW-RULE")], total: 1 }) });
    const view = render(<MeshPage api={oldApi} canOperate={false} />);
    view.rerender(<MeshPage api={newApi} canOperate={false} />);
    expect(await screen.findByRole("button", { name: "NEW-RULE" })).toBeInTheDocument();
    await act(async () => { resolveOld({ incidents: [incident("OLD-RULE")], total: 1 }); });
    expect(screen.queryByRole("button", { name: "OLD-RULE" })).toBeNull();
    expect(screen.getByRole("button", { name: "NEW-RULE" })).toBeInTheDocument();
  });
});
