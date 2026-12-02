import { describe, expect, it } from "vitest";
import { ApiClientError } from "../api/client";
import { shouldRetryPolling } from "./simulationPolling";

describe("shouldRetryPolling", () => {
  it("retries network failures, rate limiting and gateway errors", () => {
    for (const status of [0, 429, 502, 503, 504]) expect(shouldRetryPolling(new ApiClientError("x", status, "C", null))).toBe(true);
  });
  it("does not retry client errors, plain 500s or non-API errors", () => {
    for (const status of [400, 401, 403, 404, 500]) expect(shouldRetryPolling(new ApiClientError("x", status, "C", null))).toBe(false);
    expect(shouldRetryPolling(new Error("boom"))).toBe(false);
  });
});
