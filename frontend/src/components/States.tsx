import type { ReactNode } from "react";
import { ApiClientError } from "../api/client";

export function LoadingState() { return <p className="state" role="status">Loading simulation data…</p>; }
export function EmptyState({ children }: { children: ReactNode }) { return <p className="state">{children}</p>; }
export function ErrorState({ error }: { error: unknown }) {
  if (error instanceof ApiClientError && error.isPendingResult) return <p className="state pending" role="status">Not available yet. The simulation worker has not persisted this result.</p>;
  if (error instanceof ApiClientError && error.status === 401) return <p className="state error" role="alert">Authentication is required or has expired.{error.requestId ? ` Request ID: ${error.requestId}` : ""}</p>;
  if (error instanceof ApiClientError && error.status === 403) return <p className="state error" role="alert">You do not have permission to perform this action.{error.requestId ? ` Request ID: ${error.requestId}` : ""}</p>;
  if (error instanceof ApiClientError && error.status === 429) return <p className="state pending" role="status">Request rate limit exceeded. Wait before retrying.</p>;
  if (error instanceof ApiClientError) {
    // The API only emits curated safe messages (402 QUOTA_EXCEEDED, 410 APPROVAL_EXPIRED, 409/422 conflicts), so surface them.
    const detail = error.message.trim() || "A safe API error occurred.";
    return <p className="state error" role="alert">{detail}{error.code ? ` (${error.code})` : ""}{error.requestId ? ` Request ID: ${error.requestId}` : ""}</p>;
  }
  return <p className="state error" role="alert">A safe API error occurred.</p>;
}
