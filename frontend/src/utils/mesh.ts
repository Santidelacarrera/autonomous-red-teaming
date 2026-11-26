import type { MeshIncident } from "../api/types";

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

export const canDecide = (incident: MeshIncident, canOperate: boolean): boolean =>
  canOperate && incident.state === "AWAITING_APPROVAL" && incident.artifact !== null;

const CLOSABLE = new Set(["BLOCKED", "VERIFIED", "VALIDATION_FAILED", "ROLLED_BACK", "REJECTED", "AWAITING_APPROVAL"]);

/** A person can close an incident that will not progress on its own; closing re-opens detection for that finding. */
export const canClose = (incident: MeshIncident, canOperate: boolean): boolean => canOperate && CLOSABLE.has(incident.state);

export const STATE_TONE = (state: string): string =>
  state === "VERIFIED" ? "completed" : state === "AWAITING_APPROVAL" ? "waiting_approval" : ["BLOCKED", "VALIDATION_FAILED", "ROLLED_BACK", "REJECTED"].includes(state) ? "failed" : "created";
