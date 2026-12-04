export type ApiRole = "viewer" | "operator" | "admin" | "platform_admin" | "collector";

export interface AuthenticationContext {
  method: "development" | "oidc";
  strength: "standard" | "mfa";
  authenticated_at: string;
  mfa_satisfied: boolean;
}

export interface Identity {
  subject: string;
  issuer: string;
  organization_id?: string;
  roles: ApiRole[];
  permissions: string[];
  authentication: AuthenticationContext;
  token_id: string | null;
  session_id: string | null;
}

export interface SecurityAuditEvent {
  event_id: string;
  timestamp: string;
  event_type: string;
  subject: string | null;
  issuer: string | null;
  request_id: string;
  run_id: string | null;
  source: string;
  result: string;
}

export interface SecurityStatus {
  environment: string;
  authentication_provider: string;
  mfa_required_for_sensitive_actions: boolean;
  rate_limiting: string;
  audit_logging: string;
  cors_origins_configured: number;
  recent_events: SecurityAuditEvent[];
  metrics?: Record<string, number>; // platform organization only
}

export type SimulationStatus = "created" | "running" | "waiting_approval" | "resuming" | "succeeded" | "completed" | "failed" | "rejected" | "cancelled";

export interface SimulationRun {
  run_id: string;
  created_at: string;
  updated_at: string;
  status: SimulationStatus;
  scenario_id: string;
  graph_version: string;
  workflow_version: string;
  created_by: string;
  request_id: string | null;
  trace_id: string | null;
  risk_before: number | null;
  risk_after: number | null;
  blast_radius_before: number | null;
  blast_radius_after: number | null;
  approval_status: "pending" | "approved" | "rejected";
  approval_requested_at?: string | null;
  approval_timestamp: string | null;
  approval_actor: string | null;
  approval_reason: string | null;
  review_ready: boolean;
  verification_status: "verified" | "partially_verified" | "failed" | "not_run";
  artifacts: string[];
  error_code: string | null;
  cancellation_requested: boolean;
  cancellation_requested_at: string | null;
  cancellation_actor: string | null;
  created?: boolean;
}

export interface SimulationLifecycleEvent {
  event_id: string;
  timestamp: string;
  event_type: string;
  status: string;
}

export interface ApiEnvelopeError {
  error: { code: string; message: string; request_id: string };
}

export interface Page<T> { items: T[]; limit: number; offset: number; }

export interface SimulationSummary {
  data_source: "tenant-simulation-store";
  generated_at: string;
  total: number;
  active: number;
  waiting_approval: number;
  completed: number;
  failed: number;
  risk_assessed: number;
  verified_comparisons: number;
  average_risk_before: number | null;
  average_risk_after: number | null;
  average_risk_reduction: number | null;
  status_counts: Record<SimulationStatus, number>;
}

export interface InventoryImportPreview {
  normalized_bundle: Record<string, unknown>;
  assets_added: number;
  assets_updated: number;
  assets_total_if_unchanged: number;
  relationships_submitted: number;
  findings_submitted: number;
  warnings: string[];
  note: string;
}

export interface InventoryImportReceipt {
  receipt_id: string;
  assets_total: number;
  relationships_total: number;
  findings_total: number;
  assets_added: number;
  relationships_added: number;
  findings_added: number;
}

export interface UnitEconomicsReport {
  currency: "USD";
  basis: "operator-supplied-scenario";
  effective_monthly_price: string;
  variable_cost_per_customer: string;
  contribution_per_customer: string;
  contribution_margin_percent: string | null;
  monthly_revenue: string;
  monthly_operating_profit: string;
  break_even_customers: number | null;
  minimum_list_price_for_target_margin: string | null;
  cac_payback_months: string | null;
  simplified_contribution_ltv: string | null;
  ltv_to_cac: string | null;
  usage_sensitivity: { run_volume_multiplier: string; variable_cost_per_customer: string; contribution_per_customer: string; monthly_operating_profit: string }[];
  warnings: string[];
}

export interface Scenario { scenario_id: string; }

export interface ChokePoint {
  rank: number;
  kind: "node" | "edge";
  label: string;
  routes_total: number;
  routes_interrupted: number;
  risk_reduction: number;
  residual_risk: number;
  targets_isolated: string[];
  targets_still_reachable: string[];
  alternative_routes_remaining: number;
  betweenness: number;
  betweenness_rank: number;
  mitigation: { additional_infra_cost_usd: string | null; effort_minutes: number | null; source: string };
  explanation: string;
}

export interface ExposureReport {
  data_source: string;
  graph_version: string;
  methodology: string;
  routes_total: number;
  routes_truncated: boolean;
  choke_points: ChokePoint[];
  mitigation_plan: { label: string; cumulative_risk_reduction: number; routes_remaining: number }[];
  min_cut: { feasible: boolean; size: number | null; assets: string[] };
  single_points_of_failure: string[];
  unreachable_targets: string[];
  dangerous_trusts: { source: string; target: string; relationship: string }[];
  escalation_relationships: { source: string; target: string; relationship: string }[];
  notes: string[];
  /** Analyses the server did not run because the graph exceeds its work budget (e.g. "ranking", "betweenness", "single_points_of_failure"). */
  skipped?: string[];
}

export interface SimulationReview {
  run_id: string;
  generated_at: string;
  risk: { score: number };
  remediation: {
    action: string;
    relationship_type: string;
    reason: string;
    expected_risk_reduction: number;
  };
  remediation_artifact: {
    remediation_kind: string;
    file_path: string;
    content: string;
    summary: string;
    idempotency_key: string;
    content_sha256: string;
  };
  verification_preview: {
    status: "verified" | "partially_verified" | "failed" | "not_run";
    paths_removed: number;
    remaining_paths: number;
    risk_before: number;
    risk_after: number;
    risk_reduction: number;
  };
  automated_preapproval: {
    status: "recommended_for_human_approval" | "blocked";
    evaluated_at: string;
    checks: Record<string, boolean>;
    summary: string;
    requires_human_approval: true;
  };
}

export type ControlStatus = "evidence_available" | "partial_evidence" | "no_evidence" | "out_of_platform_scope";

export interface ComplianceControl {
  framework: string;
  control_id: string;
  title: string;
  status: ControlStatus;
  capabilities: string[];
  gaps: string[];
  note: string;
  evidence: Array<{ capability: string; kind: string; ref: string; present: boolean; sha256: string | null; execution: string | null; detail: string }>;
}

export interface ComplianceReport {
  generated_at: string;
  data_source: string;
  test_results_supplied: boolean;
  test_evidence_without_execution_result: number;
  summary: Record<string, Record<ControlStatus, number>>;
  disclaimers: string[];
  controls: ComplianceControl[];
}

export interface BillingUsage {
  organization_id: string;
  subscription: { plan_id: string; status: string } | null;
  note?: string;
  period?: { start: string; end: string } | null;
  usage?: Record<string, { used: number | null; limit: number | null; remaining: number | null }>;
  assets_monitored?: number | null;
  features?: string[];
  invoice_preview?: { amount: string | null; currency: string; interval: string; basis: string[]; note: string };
  ledger_durable?: boolean;
}

export interface IntelFeedStatus { configured: boolean; loaded: boolean; entries: number | null; published: string | null; age_days: number | null; error: string | null; }
export interface IntelStatus { configured: boolean; kev?: IntelFeedStatus; epss?: IntelFeedStatus; }
export interface InventorySummary { data_source: string; durable: boolean; assets: number; relationships: number; findings: number; intel: IntelStatus; }
export interface PriorityFactor { name: string; value: number; weight: number; detail: string; }
export interface PriorityItem {
  vulnerability_id: string; cve_id: string | null; title: string; asset_id: string; asset_name: string;
  status: "detected" | "confirmed" | "inferred"; evidence_refs: string[]; cvss: number;
  exploitability: number; business_impact: number; attack_path: number; risk: number; remediation_priority: number;
  factors: PriorityFactor[]; missing_factors: string[]; explanation: string;
}
export type InventoryExposure = ({ available: true; data_source: string } & ExposureReport) | { available: false; reason: string; data_source: string };
export interface PrioritiesReport {
  data_source: string; assets: number; relationships: number; findings: number;
  attack_path_basis: string; attack_path_lower_bound: boolean;
  intel: { available: boolean; note?: string; kev_entries?: number; epss_entries?: number; age_days?: { kev: number | null; epss: number | null }; status?: IntelStatus };
  items: PriorityItem[]; truncated: boolean;
}

export interface GraphNode { id: string; name: string; type: string; criticality: string; environment: string; crown_jewel: boolean; entry: boolean; findings: number; }
export interface GraphEdge { source: string; target: string; type: string; }
export interface InventoryGraph { data_source: string; truncated: boolean; nodes: GraphNode[]; edges: GraphEdge[]; }

export interface MeshChange { key: string; expected_old: string | number | boolean; new_value: string | number | boolean; }
export interface MeshIncident {
  incident_id: string; organization_id: string; state: string;
  finding: { rule_id: string; asset_id: string; certainty: string; evidence_ref: string };
  analysis: { facts: string[]; inferences: string[]; alternatives: string[]; confirmed: boolean } | null;
  artifact: { sha256: string; risk: number | null; reversible: boolean; environment: string; rationale: string; changes: MeshChange[] } | null;
  validation: { status: string; checks: Record<string, boolean>; environment: string } | null;
  execution: { status: string; reasons: string[] } | null;
  verifications: Array<{ status: string; residual_risk: number | null }>;
  history: Array<[string, string]>;
}
export interface MeshStatus {
  configured: boolean; data_source: string;
  policy: null | {
    version: string; expires_at: string; expired: boolean; minutes_remaining: number;
    allowed_assets: string[]; allowed_environments: string[]; allowed_keys: string[];
    automatic_risk_ceiling: string; auto_rollback: boolean;
    execution_limit: { max: number; window_minutes: number }; observation_window_minutes: number; max_validation_age_minutes: number;
  };
}
export interface AttackCatalogStatus {
  available: boolean; domain: string; version: string | null; techniques: number;
  source_url: string | null; source_sha256: string | null; built_at: string | null; age_days: number | null; error: string | null;
}
export interface MeshAudit { intact: boolean; total: number; events: Array<{ seq: number; event: { type: string; reason?: string } }>; }
