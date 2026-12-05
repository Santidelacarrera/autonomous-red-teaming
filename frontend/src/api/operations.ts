import { ApiClient, ApiClientError } from "./client";
import type { InventoryGraph } from "./types";

export type IncidentStatus = "open" | "investigating" | "resolved" | "closed";
export interface Observation { event_id: string; asset_id: string; occurred_at: string; source: string; category: string; outcome: string; severity: string; subject: string | null; control: string | null; configuration_state?: string | null; vulnerability_id: string | null; evidence_refs: string[]; }
export interface StoredObservation { event: Observation; collector_id: string; received_at: string; content_sha256: string; }
export interface Detection { detection_id: string; rule_id: string; asset_id: string; source: string; collector_id: string; title: string; severity: string; event_ids: string[]; evidence_basis: string; observed_at: string; }
export interface InvestigationRun {
  run_id: string; playbook_id: string; version: string; status: string; generated_at: string;
  inventory_digest: string; automatic_execution: false; recommendations: string[];
  steps: { agent_id: string; tool: string; status: string; detail: string; evidence_refs: string[]; duration_ms: number | null }[];
}
export interface SecurityIncident {
  incident_id: string; asset_id: string; source: string; collector_id: string; severity: string; title: string;
  status: IncidentStatus; assignee: string | null; version: number; last_observed_at: string;
  detection_ids: string[]; event_ids: string[]; verification_event_id: string | null;
  timeline: { action: string; actor: string; at: string; reason: string; evidence_event_id: string | null }[];
  playbook_runs: InvestigationRun[];
}
export interface OperationsSummary { events: number; detections: number; incidents: number; active_incidents: number; durable: boolean; evidence_basis: string; incident_status_counts: Record<IncidentStatus, number>; inventory?: { assets: number; findings: number; relationships: number }; storage?: { retained_bytes: number; replay_ids: number; retained_byte_limit: number; replay_id_limit: number }; }
export interface IncidentChange { expected_version: number; status?: IncidentStatus; assignee?: string | null; reason: string; verification_event_id?: string; }
export interface OperationsPageData<T> { items: T[]; total: number; limit: number; offset: number; }
export interface IncidentEvidence { events: StoredObservation[]; detections: Detection[]; verification_candidates: StoredObservation[]; }
export interface IncidentArchive { format: "art-security-incident-v1"; encoding: "utf-8"; sha256: string; content: string; }
export interface InventoryFinding {
  finding_id: string;
  vulnerability: { vulnerability_id: string; title: string; cve_id: string | null; severity: string; affected_asset_id: string };
  status: string;
  evidence_refs: string[];
}

export class OperationsApi {
  constructor(private readonly client: ApiClient) {}
  private async read<T>(path: string, timeoutMs = 10_000): Promise<T> {
    try { return await this.client.request<T>(path, {}, "json", timeoutMs); }
    catch (error: unknown) {
      // A route change can overlap a preceding read's tenant admission. Retry one
      // rejected GET after its bounded server hint; mutations always remain explicit.
      if (!(error instanceof ApiClientError) || error.status !== 503 || error.code !== "ANALYSIS_BUSY"
        || error.retryAfterSeconds === null || error.retryAfterSeconds < 0 || error.retryAfterSeconds > 2) throw error;
      await new Promise<void>((resolve) => globalThis.setTimeout(resolve, error.retryAfterSeconds! * 1000));
      return this.client.request<T>(path, {}, "json", timeoutMs);
    }
  }
  summary(): Promise<OperationsSummary> { return this.read("/api/v1/operations/summary"); }
  inventoryAssets(): Promise<InventoryGraph> { return this.read("/api/v1/inventory/graph"); }
  inventoryFindings(assetId: string, query = "", offset = 0): Promise<OperationsPageData<InventoryFinding>> {
    const parameters = new URLSearchParams({ asset_id: assetId, limit: "50", offset: String(offset) });
    if (query.trim()) parameters.set("query", query.trim());
    return this.read(`/api/v1/inventory/findings?${parameters}`);
  }
  incidents(status?: IncidentStatus, offset = 0): Promise<OperationsPageData<SecurityIncident>> {
    const query = new URLSearchParams({ limit: "25", offset: String(offset) });
    if (status) query.set("status", status);
    return this.read(`/api/v1/incidents?${query}`);
  }
  incident(id: string): Promise<SecurityIncident> { return this.read(`/api/v1/incidents/${encodeURIComponent(id)}`); }
  evidence(id: string): Promise<IncidentEvidence> { return this.read(`/api/v1/incidents/${encodeURIComponent(id)}/evidence`); }
  exportIncident(id: string): Promise<IncidentArchive> { return this.read(`/api/v1/incidents/${encodeURIComponent(id)}/export`, 25_000); }
  update(id: string, change: IncidentChange): Promise<SecurityIncident> {
    return this.client.request(`/api/v1/incidents/${encodeURIComponent(id)}/update`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(change) });
  }
  ingest(batch: Record<string, unknown>): Promise<{ accepted: number; duplicates: number; detections_created: number; incidents_created: number }> {
    return this.client.request("/api/v1/telemetry/events", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(batch) });
  }
  playbook(id: string, version: number, playbookId: string, includePaths: boolean): Promise<SecurityIncident> {
    return this.client.request(`/api/v1/incidents/${encodeURIComponent(id)}/playbooks`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ expected_version: version, playbook_id: playbookId, include_attack_paths: includePaths }) }, "json", 60_000);
  }
}
