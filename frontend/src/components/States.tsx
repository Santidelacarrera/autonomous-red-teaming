import type { ReactNode } from "react";
import { ApiClientError } from "../api/client";

export function LoadingState() { return <p className="state" role="status">Loading simulation data…</p>; }
export function EmptyState({ children }: { children: ReactNode }) { return <p className="state">{children}</p>; }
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
  if (error instanceof ApiClientError) {
    // The API only emits curated safe messages (402 QUOTA_EXCEEDED, 410 APPROVAL_EXPIRED, 409/422 conflicts), so surface them.
    const detail = error.message.trim() || "A safe API error occurred.";
    return <p className="state error" role="alert">{detail}{error.code ? ` (${error.code})` : ""}{error.requestId ? ` Request ID: ${error.requestId}` : ""}</p>;
  }
  return <p className="state error" role="alert">A safe API error occurred.</p>;
}
