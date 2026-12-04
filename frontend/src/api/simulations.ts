import { ApiClient } from "./client";
import type { InventoryImportPreview, InventoryImportReceipt, SimulationSummary, UnitEconomicsReport } from "./types";
import type { AttackCatalogStatus, InventoryGraph, MeshAudit, MeshIncident, MeshStatus, BillingUsage, ComplianceReport, ExposureReport, InventoryExposure, Page, PrioritiesReport, Scenario, SecurityStatus, SimulationLifecycleEvent, SimulationReview, SimulationRun, SimulationStatus } from "./types";

const ANALYSIS_TIMEOUT_MS = 30_000;

export class SimulationApi {
  constructor(private readonly client: ApiClient) {}

  summary(): Promise<SimulationSummary> { return this.client.request("/api/v1/simulations/summary"); }
  unitEconomics(scenario: Record<string, string | number | null>): Promise<UnitEconomicsReport> {
    return this.client.request("/api/v1/billing/unit-economics", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(scenario) });
  }
  validateInventory(bundle: Record<string, unknown>): Promise<InventoryImportPreview> {
    return this.client.request("/api/v1/inventory/validate", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(bundle) });
  }
  importInventory(bundle: Record<string, unknown>): Promise<InventoryImportReceipt> {
    return this.client.request("/api/v1/inventory/import", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(bundle) });
  }

  list(limit = 50, offset = 0, status?: SimulationStatus): Promise<Page<SimulationRun>> {
    const query = new URLSearchParams({ limit: String(limit), offset: String(offset) });
    if (status) query.set("status", status);
    return this.client.request(`/api/v1/simulations?${query}`);
  }

  get(runId: string): Promise<SimulationRun> { return this.client.request(`/api/v1/simulations/${runId}`); }
  scenarios(): Promise<{ items: Scenario[] }> { return this.client.request("/api/v1/scenarios"); }
  securityStatus(): Promise<SecurityStatus> { return this.client.request("/api/v1/security/status"); }
  async logout(): Promise<void> { await this.client.request<void>("/api/v1/logout", { method: "POST" }); }
  createBatch(scenarioIds: string[], count: number, idempotencyKey: string): Promise<{ items: SimulationRun[]; count: number }> {
    return this.client.request("/api/v1/simulations/batch", { method: "POST", headers: { "Content-Type": "application/json", "Idempotency-Key": idempotencyKey }, body: JSON.stringify({ scenario_ids: scenarioIds, count }) });
  }
  decide(runId: string, decision: "approved" | "rejected", reason: string): Promise<SimulationRun> {
    return this.client.request(`/api/v1/simulations/${runId}/approval`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ decision, reason }) });
  }
  review(runId: string): Promise<SimulationReview> { return this.client.request(`/api/v1/simulations/${runId}/review`); }
  cancel(runId: string): Promise<SimulationRun> {
    return this.client.request(`/api/v1/simulations/${runId}/cancel`, { method: "POST" });
  }
  events(runId: string): Promise<{ items: SimulationLifecycleEvent[] }> {
    return this.client.request(`/api/v1/simulations/${runId}/events`);
  }
  risk(runId: string): Promise<{ risk_before: number | null; risk_after: number | null; risk_delta: number | null }> {
    return this.client.request(`/api/v1/simulations/${runId}/risk`);
  }
  complianceReport(framework?: string): Promise<ComplianceReport> {
    const query = framework ? `?framework=${encodeURIComponent(framework)}` : "";
    return this.client.request(`/api/v1/compliance/report${query}`);
  }
  complianceReportPdf(framework?: string): Promise<Blob> {
    const query = new URLSearchParams({ format: "pdf" });
    if (framework) query.set("framework", framework);
    return this.client.request(`/api/v1/compliance/report?${query}`, { headers: { Accept: "application/pdf" } }, "blob");
  }
  billingUsage(): Promise<BillingUsage> { return this.client.request("/api/v1/billing/usage"); }
  // Server analysis budget is 20 s; the default 10 s client timeout would abort a valid slow analysis.
  inventoryExposure(): Promise<InventoryExposure> { return this.client.request("/api/v1/inventory/exposure", {}, "json", ANALYSIS_TIMEOUT_MS); }
  inventoryGraph(): Promise<InventoryGraph> { return this.client.request("/api/v1/inventory/graph"); }
  priorities(limit = 50): Promise<PrioritiesReport> { return this.client.request(`/api/v1/inventory/priorities?limit=${limit}`, {}, "json", ANALYSIS_TIMEOUT_MS); }
  meshIncidents(limit = 200): Promise<{ incidents: MeshIncident[]; total: number }> { return this.client.request(`/api/v1/mesh/incidents?limit=${limit}`); }
  meshClose(incidentId: string): Promise<MeshIncident> { return this.client.request(`/api/v1/mesh/incidents/${incidentId}/close`, { method: "POST" }); }
  attackCatalog(): Promise<AttackCatalogStatus> { return this.client.request("/api/v1/attack/catalog"); }
  meshStatus(): Promise<MeshStatus> { return this.client.request("/api/v1/mesh/status"); }
  meshAudit(limit = 100): Promise<MeshAudit> { return this.client.request(`/api/v1/mesh/audit?limit=${limit}`); }
  meshScan(assetId: string): Promise<{ incidents: MeshIncident[] }> {
    return this.client.request("/api/v1/mesh/scan", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ asset_id: assetId }) });
  }
  meshMonitor(incidentId: string): Promise<MeshIncident> { return this.client.request(`/api/v1/mesh/incidents/${incidentId}/monitor`, { method: "POST" }); }
  meshReportPdf(): Promise<Blob> { return this.client.request("/api/v1/mesh/report?format=pdf", { headers: { Accept: "application/pdf" } }, "blob"); }
  meshApprove(incidentId: string, artifactSha256: string): Promise<MeshIncident> {
    return this.client.request(`/api/v1/mesh/incidents/${incidentId}/approve`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ artifact_sha256: artifactSha256 }) });
  }
  meshReject(incidentId: string): Promise<MeshIncident> { return this.client.request(`/api/v1/mesh/incidents/${incidentId}/reject`, { method: "POST" }); }
  exposure(runId: string): Promise<ExposureReport> {
    return this.client.request(`/api/v1/simulations/${runId}/exposure`);
  }
  result<T>(runId: string, section: "attack-paths" | "blast-radius" | "remediations" | "verification" | "report"): Promise<T> {
    return this.client.request(`/api/v1/simulations/${runId}/${section}`);
  }
}
