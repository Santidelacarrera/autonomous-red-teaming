import { describe, expect, it } from "vitest";
import { formatTimestamp } from "./format";

describe("formatTimestamp", () => {
  it("formats a valid ISO timestamp", () => {
    expect(formatTimestamp("2026-06-15T12:00:00Z")).toMatch(/2026/);
  });

  it("returns a dash instead of throwing for an invalid timestamp", () => {
    for (const value of ["", "not-a-date", "2026-13-45"]) expect(formatTimestamp(value)).toBe("—");
  });
});
