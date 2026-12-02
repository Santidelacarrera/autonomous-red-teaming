import type { Identity, SimulationRun } from "../api/types";

export const makeRun = (over: Partial<SimulationRun> = {}): SimulationRun => ({
  run_id: "abcdef12-0000-4000-8000-000000000001", created_at: "2026-01-01T00:00:00Z", updated_at: "2026-01-01T00:00:00Z", status: "running",
  scenario_id: "phishing-baseline", graph_version: "g1", workflow_version: "w1", created_by: "alice", request_id: null, trace_id: null,
  risk_before: 7.25, risk_after: null, blast_radius_before: null, blast_radius_after: null, approval_status: "pending", approval_timestamp: null,
  approval_actor: null, approval_reason: null, review_ready: false, verification_status: "not_run", artifacts: [], error_code: null,
  cancellation_requested: false, cancellation_requested_at: null, cancellation_actor: null, ...over,
} as SimulationRun);

export const makeIdentity = (role: "viewer" | "operator" | "admin", permissions: string[]): Identity => ({
  subject: `${role}-user`, issuer: "test", roles: [role], permissions,
  authentication: { method: "development", strength: "standard", authenticated_at: "2026-01-01T00:00:00Z", mfa_satisfied: false }, token_id: null, session_id: null,
});
