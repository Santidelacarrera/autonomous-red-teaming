import type { ReactNode } from "react";
import { ApiClientError } from "../api/client";

export function LoadingState() { return <p className="state" role="status">Loading simulation data…</p>; }
export function EmptyState({ children }: { children: ReactNode }) { return <p className="state">{children}</p>; }
// Fixed wording for the approval/cancellation gate codes so the guidance does not depend on the server's message text.
const CURATED_MESSAGES: Readonly<Record<string, string>> = {
  ANALYSIS_BUSY: "An analysis is still running or all analysis slots are occupied. Wait a moment, then refresh. Existing work is still bounded.",
  APPROVAL_STATE_CONFLICT: "This approval was already decided or the run changed state. The page was refreshed; review the current state before trying again.",
  APPROVAL_BLOCKED: "Automated pre-approval blocked this proposal, so it cannot be approved. You can still reject it.",
  CANCELLATION_NOT_CONFIGURED: "Cancellation is not configured on this deployment.",
  APPROVAL_EXPIRED: "The approval window expired before the decision was recorded, so the run was rejected automatically. Start a new simulation if it is still needed.",
};
const GENERIC_FORBIDDEN = new Set(["FORBIDDEN", "AUTHORIZATION_DENIED"]);
export function ErrorState({ error }: { error: unknown }) {
  if (error instanceof ApiClientError && error.isPendingResult) return <p className="state pending" role="status">Not available yet. The simulation worker has not persisted this result.</p>;
  if (error instanceof ApiClientError && error.status === 401) return <p className="state error" role="alert">Authentication is required or has expired.{error.requestId ? ` Request ID: ${error.requestId}` : ""}</p>;
  if (error instanceof ApiClientError && error.status === 403) {
    const id = error.requestId ? ` Request ID: ${error.requestId}` : "";
    if (error.code === "MFA_REQUIRED") return <p className="state error" role="alert">Step-up sign-in (MFA) is required for this action. Sign in again with multi-factor authentication, then retry. ({error.code}){id}</p>;
    // Other curated 403 codes (e.g. MESH_OUT_OF_SCOPE) carry a safe message; the generic ones stay generic.
    if (error.code && !GENERIC_FORBIDDEN.has(error.code) && error.message.trim()) return <p className="state error" role="alert">{error.message.trim()} ({error.code}){id}</p>;
    return <p className="state error" role="alert">You do not have permission to perform this action.{id}</p>;
  }
  if (error instanceof ApiClientError && error.status === 429) return <p className="state pending" role="status">Request rate limit exceeded. Wait before retrying.</p>;
  if (error instanceof ApiClientError && CURATED_MESSAGES[error.code]) {
    return <p className="state error" role="alert">{CURATED_MESSAGES[error.code]} ({error.code}){error.requestId ? ` Request ID: ${error.requestId}` : ""}</p>;
  }
  if (error instanceof ApiClientError && error.status === 410) {
    return <p className="state error" role="alert">This request is no longer valid because it expired. The page was refreshed with the current state.{error.code ? ` (${error.code})` : ""}{error.requestId ? ` Request ID: ${error.requestId}` : ""}</p>;
  }
  if (error instanceof ApiClientError) {
    // The API only emits curated safe messages (402 QUOTA_EXCEEDED, 410 APPROVAL_EXPIRED, 409/422 conflicts), so surface them.
    const detail = error.message.trim() || "A safe API error occurred.";
    return <p className="state error" role="alert">{detail}{error.code ? ` (${error.code})` : ""}{error.requestId ? ` Request ID: ${error.requestId}` : ""}</p>;
  }
  return <p className="state error" role="alert">A safe API error occurred.</p>;
}
