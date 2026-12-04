export const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SOURCE_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/;
const SUBJECT_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$/;
export type ObservationCategory = "configuration" | "authentication" | "vulnerability" | "verification";
export type VerificationTarget = "configuration" | "authentication" | "vulnerability";
export type Control = "public_access" | "privileged_access" | "security_logging" | "transport_security";
export interface ObservationDraft {
  assetId: string; source: string; occurredAt: string; category: ObservationCategory;
  outcome: "success" | "failure" | "unknown"; severity: "low" | "medium" | "high" | "critical";
  control: Control; configurationState: "insecure" | "secure" | "unknown";
  subject: string; vulnerabilityId: string; evidence: string; verificationTarget: VerificationTarget;
}
export function newObservationDraft(): ObservationDraft {
  return { assetId: "", source: "", occurredAt: new Date().toISOString(), category: "configuration", outcome: "failure", severity: "high",
    control: "public_access", configurationState: "insecure", subject: "", vulnerabilityId: "", evidence: "", verificationTarget: "configuration" };
}
export function buildObservationBatch(draft: ObservationDraft, eventId: string, now = Date.now()): Record<string, unknown> {
  if (!UUID_PATTERN.test(draft.assetId.trim())) throw new Error("Choose an inventoried asset or enter its complete UUID.");
  if (!SOURCE_PATTERN.test(draft.source.trim())) throw new Error("Enter a source alias using letters, numbers, dots, colons, slashes, underscores or hyphens (up to 128 characters).");
  if (!UUID_PATTERN.test(eventId)) throw new Error("A valid event UUID is required.");
  const occurred = Date.parse(draft.occurredAt);
  const iso = /^(\d{4})-(\d{2})-(\d{2})T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,6})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/i.exec(draft.occurredAt);
  const calendarDay = iso ? new Date(Date.UTC(Number(iso[1]), Number(iso[2]) - 1, Number(iso[3]))).toISOString().slice(0, 10) : "";
  if (!iso || !Number.isFinite(occurred) || calendarDay !== draft.occurredAt.slice(0, 10)) throw new Error("Enter the source observation time as ISO 8601 with an explicit timezone and a valid calendar date.");
  if (occurred < now - 7 * 86_400_000 || occurred > now + 5 * 60_000) throw new Error("Observation time must be within the last seven days and no more than five minutes ahead.");
  const references = draft.evidence.split(/\r?\n/).map((value) => value.trim()).filter(Boolean);
  if (references.length < 1 || references.length > 8 || references.some((value) => value.length > 256 || Array.from(value).some((character) => character.charCodeAt(0) < 32 || character.charCodeAt(0) === 127))) throw new Error("Provide one to eight evidence references, one per line, up to 256 characters each. Do not paste raw logs or credentials.");
  const target = draft.category === "verification" ? draft.verificationTarget : draft.category;
  const subject = draft.subject.trim();
  if (target === "authentication" && subject && !SUBJECT_PATTERN.test(subject)) throw new Error("Use an opaque authentication subject up to 128 characters with no spaces or control characters.");
  if (target === "vulnerability" && !UUID_PATTERN.test(draft.vulnerabilityId.trim())) throw new Error("Enter the inventory finding UUID for this asset.");
  const event: Record<string, unknown> = {
    event_id: eventId, asset_id: draft.assetId.trim(), source: draft.source.trim(), occurred_at: new Date(occurred).toISOString(),
    category: draft.category, severity: draft.severity, evidence_refs: references,
  };
  if (target === "configuration") event.control = draft.control;
  if (draft.category === "configuration") event.configuration_state = draft.configurationState;
  if (target === "authentication" && subject) event.subject = subject;
  if (target === "vulnerability") event.vulnerability_id = draft.vulnerabilityId.trim();
  if (draft.category === "authentication" || draft.category === "verification") event.outcome = draft.outcome;
  const batch = { events: [event] };
  if (new TextEncoder().encode(JSON.stringify(batch)).length > 65_536) throw new Error("The event batch exceeds 64 KiB.");
  return batch;
}
