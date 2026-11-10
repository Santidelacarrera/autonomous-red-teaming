import type { ChokePoint } from "../api/types";

const UNKNOWN = "not available";

export function formatPercent(value: number): string { return `${(value * 100).toFixed(1)}%`; }

/** Unknown mitigation cost/time is shown as unavailable, never as zero. */
export function formatCost(point: ChokePoint): string {
  const { additional_infra_cost_usd: cost, effort_minutes: minutes } = point.mitigation;
  return `${cost === null ? UNKNOWN : `$${cost} USD`} · ${minutes === null ? UNKNOWN : `${minutes} min`}`;
}
