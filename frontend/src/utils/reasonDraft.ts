// The approval rationale survives a forced re-login (401 swaps the app for the login page). Never store tokens here.
const PREFIX = "art-sim.draft.reason.";

export function loadReasonDraft(runId: string): string {
  try { return sessionStorage.getItem(PREFIX + runId) ?? ""; } catch { return ""; }
}

export function saveReasonDraft(runId: string, value: string): void {
  try { if (value) sessionStorage.setItem(PREFIX + runId, value); else sessionStorage.removeItem(PREFIX + runId); } catch { /* storage unavailable: the draft is just not kept */ }
}

export function clearReasonDrafts(): void {
  try { for (const key of Object.keys(sessionStorage)) if (key.startsWith(PREFIX)) sessionStorage.removeItem(key); } catch { /* ignore */ }
}
