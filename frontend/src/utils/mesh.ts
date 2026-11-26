import type { MeshIncident, MeshStatus } from "../api/types";

export const RISK_LABEL: Record<number, string> = { 1: "low", 2: "medium", 3: "high", 4: "critical" };

export function riskLabel(risk: number | null): string {
  return risk === null ? "undetermined" : (RISK_LABEL[risk] ?? "undetermined");
}

/** What the platform did (or is waiting for), in words an operator can act on. */
export function outcome(incident: MeshIncident): string {
  switch (incident.state) {
    case "AWAITING_APPROVAL": return "Waiting for a human decision. Nothing has been applied.";
    case "VERIFIED": return "Applied and verified on the observed state.";
    case "ROLLED_BACK": return "A regression was detected and the change was reverted.";
    case "VALIDATION_FAILED": return "Validation failed. Nothing was applied.";
    case "BLOCKED": return `Blocked: ${incident.history[incident.history.length - 1]?.[1] ?? "see history"}. Nothing further runs without a person.`;
    case "REJECTED": case "CLOSED": return "Closed.";
    default: return "In progress.";
  }
}

/** One honest line about what the organization may do now; an expired policy denies every change. */
export function scopeNotice(status: MeshStatus): { readonly tone: "ok" | "warn" | "error"; readonly text: string } {
  const policy = status.policy;
  if (!status.configured || policy === null) return { tone: "warn", text: "No connector or policy is configured for your organization: nothing can be scanned or changed." };
  if (policy.expired) return { tone: "error", text: `Policy ${policy.version} has expired: every change is denied until an administrator renews it.` };
  const days = Math.floor(policy.minutes_remaining / 1440);
  const left = days >= 1 ? `${days} day${days === 1 ? "" : "s"}` : `${policy.minutes_remaining} minutes`;
  return {
    tone: days < 3 ? "warn" : "ok",
    text: `Policy ${policy.version} (${left} left) allows ${policy.allowed_assets.join(", ") || "no assets"} in ${policy.allowed_environments.join(", ") || "no environments"}; automatic changes are limited to ${policy.automatic_risk_ceiling} risk. Source: ${status.data_source}.`,
  };
}

export const canDecide = (incident: MeshIncident, canOperate: boolean): boolean =>
  canOperate && incident.state === "AWAITING_APPROVAL" && incident.artifact !== null;

const CLOSABLE = new Set(["BLOCKED", "VERIFIED", "VALIDATION_FAILED", "ROLLED_BACK", "REJECTED", "AWAITING_APPROVAL"]);

/** A person can close an incident that will not progress on its own; closing re-opens detection for that finding. */
export const canClose = (incident: MeshIncident, canOperate: boolean): boolean => canOperate && CLOSABLE.has(incident.state);

export const STATE_TONE = (state: string): string =>
  state === "VERIFIED" ? "completed" : state === "AWAITING_APPROVAL" ? "waiting_approval" : ["BLOCKED", "VALIDATION_FAILED", "ROLLED_BACK", "REJECTED"].includes(state) ? "failed" : "created";
