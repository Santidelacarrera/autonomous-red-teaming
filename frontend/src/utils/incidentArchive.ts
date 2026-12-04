import { ApiClientError } from "../api/client";
import type { IncidentArchive } from "../api/operations";

export async function verifyIncidentArchive(archive: IncidentArchive, incidentId: string): Promise<void> {
  const invalid = () => new ApiClientError("The evidence archive failed integrity validation. No file was downloaded.", 0, "EVIDENCE_INTEGRITY_FAILED", null);
  if (archive?.format !== "art-security-incident-v1" || archive.encoding !== "utf-8" ||
      typeof archive.content !== "string" || !/^[a-f0-9]{64}$/.test(archive.sha256)) throw invalid();
  const encoded = new TextEncoder().encode(archive.content);
  if (encoded.length > 8 * 1024 * 1024) throw invalid();
  if (!globalThis.crypto?.subtle) throw new ApiClientError("Evidence verification requires a secure browser context.", 0, "EVIDENCE_INTEGRITY_UNAVAILABLE", null);
  const digest = Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", encoded)), (value) => value.toString(16).padStart(2, "0")).join("");
  if (digest !== archive.sha256) throw invalid();
  let content: { schema_version?: unknown; incident?: { incident_id?: unknown } };
  try { content = JSON.parse(archive.content) as typeof content; } catch { throw invalid(); }
  if (!content || content.schema_version !== "1.0" || content.incident?.incident_id !== incidentId) throw invalid();
}
