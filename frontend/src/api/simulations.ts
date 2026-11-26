import { ApiClient } from "./client";
import type { InventoryGraph, MeshAudit, MeshIncident, MeshStatus, BillingUsage, ComplianceReport, ExposureReport, Identity, InventoryExposure, InventorySummary, Page, PrioritiesReport, Scenario, SecurityStatus, SimulationLifecycleEvent, SimulationReview, SimulationRun, SimulationStatus } from "./types";

export class SimulationApi {
  constructor(private readonly client: ApiClient) {}

  list(limit = 50, offset = 0, status?: SimulationStatus): Promise<Page<SimulationRun>> {
    const query = new URLSearchParams({ limit: String(limit), offset: String(offset) });
    if (status) query.set("status", status);
    return this.client.request(`/api/v1/simulations?${query}`);
  }

  get(runId: string): Promise<SimulationRun> { return this.client.request(`/api/v1/simulations/${runId}`); }
  scenarios(): Promise<{ items: Scenario[] }> { return this.client.request("/api/v1/scenarios"); }
  identity(): Promise<Identity> { return this.client.request("/api/v1/identity"); }
  securityStatus(): Promise<SecurityStatus> { return this.client.request("/api/v1/security/status"); }
  async logout(): Promise<void> { await this.client.request<void>("/api/v1/logout", { method: "POST" }); }
  create(scenarioId: string, idempotencyKey: string): Promise<SimulationRun> {
    return this.client.request("/api/v1/simulations", { method: "POST", headers: { "Content-Type": "application/json", "Idempotency-Key": idempotencyKey }, body: JSON.stringify({ scenario_id: scenarioId }) });
  }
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
  inventoryExposure(): Promise<InventoryExposure> { return this.client.request("/api/v1/inventory/exposure"); }
  inventory(): Promise<InventorySummary> { return this.client.request("/api/v1/inventory"); }
  inventoryGraph(): Promise<InventoryGraph> { return this.client.request("/api/v1/inventory/graph"); }
  priorities(limit = 50): Promise<PrioritiesReport> { return this.client.request(`/api/v1/inventory/priorities?limit=${limit}`); }
  meshIncidents(limit = 200): Promise<{ incidents: MeshIncident[]; total: number }> { return this.client.request(`/api/v1/mesh/incidents?limit=${limit}`); }
  meshClose(incidentId: string): Promise<MeshIncident> { return this.client.request(`/api/v1/mesh/incidents/${incidentId}/close`, { method: "POST" }); }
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
