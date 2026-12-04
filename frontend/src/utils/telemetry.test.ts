import { describe, expect, it } from "vitest";
import { buildObservationBatch, newObservationDraft } from "./telemetry";

const id = "00000000-0000-4000-8000-000000000001";
const now = Date.parse("2026-12-04T12:00:00Z");
const draft = () => ({ ...newObservationDraft(), assetId: id, source: "source/export", occurredAt: "2026-12-04T11:00:00-01:00", evidence: "audit://record/1\naudit://record/2" });

describe("Observation payloads", () => {
  it("normalizes time while keeping the supplied stable event ID and only relevant configuration fields", () => {
    expect(buildObservationBatch({ ...draft(), subject: "irrelevant", vulnerabilityId: id }, id, now)).toEqual({ events: [{ event_id: id, asset_id: id, source: "source/export", occurred_at: "2026-12-04T12:00:00.000Z", category: "configuration", severity: "high", evidence_refs: ["audit://record/1", "audit://record/2"], control: "public_access", configuration_state: "insecure" }] });
  });

  it("sends authentication qualifiers without leaking irrelevant configuration or finding values", () => {
    const batch = buildObservationBatch({ ...draft(), category: "authentication", subject: "opaque:user-1", vulnerabilityId: id }, id, now);
    expect(batch).toEqual({ events: [expect.objectContaining({ category: "authentication", subject: "opaque:user-1", outcome: "failure" })] });
    const event = (batch.events as Record<string, unknown>[])[0];
    expect(event).not.toHaveProperty("control"); expect(event).not.toHaveProperty("configuration_state"); expect(event).not.toHaveProperty("vulnerability_id");
  });

  it("binds verification to the chosen finding and requires its full inventory UUID", () => {
    const batch = buildObservationBatch({ ...draft(), category: "verification", verificationTarget: "vulnerability", vulnerabilityId: id, outcome: "success" }, id, now);
    expect(batch).toEqual({ events: [expect.objectContaining({ category: "verification", vulnerability_id: id, outcome: "success" })] });
    expect((batch.events as Record<string, unknown>[])[0]).not.toHaveProperty("control");
    expect(() => buildObservationBatch({ ...draft(), category: "vulnerability", vulnerabilityId: "CVE-2026-1234" }, id, now)).toThrow(/inventory finding UUID/);
  });

  it.each(["2026-12-04T12:00:00", "invalid", "December 4, 2026 12:00:00Z", "2026-11-31T12:00:00Z", "2026-11-26T12:00:00Z", "2026-12-04T12:06:00Z"])("rejects ambiguous or inadmissible time %s", (occurredAt) => {
    expect(() => buildObservationBatch({ ...draft(), occurredAt }, id, now)).toThrow();
  });

  it.each(["", "x".repeat(257), Array(9).fill("ref").join("\n"), "record\tsecret", "record\u007f"])("rejects missing, excessive or unsafe evidence references", (evidence) => {
    expect(() => buildObservationBatch({ ...draft(), evidence }, id, now)).toThrow(/one to eight evidence references/);
  });

  it("rejects invalid asset IDs, source aliases and subjects before submission", () => {
    expect(() => buildObservationBatch({ ...draft(), assetId: "web" }, id, now)).toThrow(/complete UUID/);
    expect(() => buildObservationBatch({ ...draft(), source: "source with spaces" }, id, now)).toThrow(/source alias/);
    expect(() => buildObservationBatch({ ...draft(), category: "authentication", subject: "private user" }, id, now)).toThrow(/opaque authentication subject/);
  });
});
