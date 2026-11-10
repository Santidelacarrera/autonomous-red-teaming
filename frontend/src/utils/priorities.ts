import type { IntelFeedStatus, PriorityItem } from "../api/types";

/** Feeds older than this are shown as stale: KEV and EPSS both publish daily. */
export const STALE_AFTER_DAYS = 3;

export type FeedHealth = "fresh" | "stale" | "error" | "not-loaded" | "not-configured";

export function feedHealth(feed: IntelFeedStatus | undefined): FeedHealth {
  if (!feed || !feed.configured) return "not-configured";
  if (feed.error && !feed.loaded) return "error";
  if (!feed.loaded) return "not-loaded";
  if (feed.error) return "error"; // loaded, but the latest file was rejected: serving the previous one
  return feed.age_days !== null && feed.age_days > STALE_AFTER_DAYS ? "stale" : "fresh";
}

export const FEED_HEALTH_LABEL: Record<FeedHealth, string> = {
  fresh: "fresh",
  stale: "stale",
  error: "last update rejected",
  "not-loaded": "not loaded",
  "not-configured": "not configured",
};

export const MISSING_FACTOR_LABEL: Record<string, string> = {
  epss: "EPSS not available",
  kev: "KEV not available",
  mitigation_cost: "mitigation cost unknown",
};

export function missingLabel(name: string): string {
  return MISSING_FACTOR_LABEL[name] ?? `${name} not available`;
}

/** 0-100 score as a bar width; clamps so a malformed value can never overflow its track. */
export function barWidth(value: number): string {
  return `${Math.max(0, Math.min(100, value))}%`;
}

export function riskBand(risk: number): "critical" | "high" | "medium" | "low" {
  if (risk >= 60) return "critical";
  if (risk >= 35) return "high";
  if (risk >= 15) return "medium";
  return "low";
}

export function topRisk(items: readonly PriorityItem[]): number | null {
  return items.length ? Math.max(...items.map((item) => item.risk)) : null;
}

export function confirmedCount(items: readonly PriorityItem[]): number {
  return items.filter((item) => item.status === "confirmed").length;
}
