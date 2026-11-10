import type { ControlStatus } from "../api/types";

export const STATUS_LABEL: Record<ControlStatus, string> = {
  evidence_available: "evidence available",
  partial_evidence: "partial evidence",
  no_evidence: "no evidence",
  out_of_platform_scope: "out of platform scope",
};

export const FRAMEWORKS: ReadonlyArray<{ readonly value: string; readonly label: string }> = [
  { value: "", label: "All frameworks" },
  { value: "soc2-tsc", label: "SOC 2 (TSC)" },
  { value: "iso27001-2022", label: "ISO/IEC 27001:2022" },
  { value: "nist-csf-2.0", label: "NIST CSF 2.0" },
  { value: "cis-v8", label: "CIS Controls v8" },
];

export function totalsByStatus(summary: Record<string, Record<ControlStatus, number>>): Record<ControlStatus, number> {
  const totals: Record<ControlStatus, number> = { evidence_available: 0, partial_evidence: 0, no_evidence: 0, out_of_platform_scope: 0 };
  for (const counts of Object.values(summary)) {
    for (const status of Object.keys(totals) as ControlStatus[]) totals[status] += counts[status];
  }
  return totals;
}

/** Unknown limits render as "unlimited" only when the API says null; the price is never defaulted to zero. */
export function formatLimit(limit: number | null): string { return limit === null ? "unlimited" : String(limit); }

/** An unconfigured or unmeasurable price is "unknown", never zero. */
export function formatPrice(amount: string | null, currency: string, interval?: string): string {
  return amount === null ? "unknown" : `${amount} ${currency}${interval ? ` / ${interval === "annual" ? "year" : "month"}` : ""}`;
}

/** A gauge nobody measured yet is "not measured", never zero. */
export function formatUsed(used: number | null): string { return used === null ? "not measured" : String(used); }
