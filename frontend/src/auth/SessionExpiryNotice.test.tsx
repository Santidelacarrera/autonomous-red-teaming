import { act, cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { SessionExpiryNotice } from "./SessionExpiryNotice";
import { tokenExpiry } from "./tokenExpiry";

const b64 = (value: unknown) => btoa(JSON.stringify(value)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
const jwt = (exp: number) => `${b64({ alg: "RS256" })}.${b64({ exp })}.sig`;

afterEach(() => { cleanup(); vi.useRealTimers(); });

describe("SessionExpiryNotice", () => {
  it("reads exp from a JWT and ignores opaque or development tokens", () => {
    expect(tokenExpiry(jwt(1_800_000_000))).toBe(1_800_000_000_000);
    expect(tokenExpiry("development:operator:alice")).toBeNull();
    expect(tokenExpiry("a.b.c")).toBeNull();
    expect(tokenExpiry(null)).toBeNull();
    expect(tokenExpiry(jwt(Number.MAX_VALUE))).toBeNull();
  });

  it("does not describe an expired credential as having a minute left", () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-01-01T00:00:00Z"));
    render(<SessionExpiryNotice token={jwt(Date.now() / 1000)} />);
    expect(screen.getByRole("alert")).toHaveTextContent("Session has expired");
    expect(screen.queryByRole("status")).toBeNull();
  });

  it("warns only in the last two minutes", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-01-01T00:00:00Z"));
    const exp = Date.parse("2026-01-01T00:05:00Z") / 1000;
    render(<SessionExpiryNotice token={jwt(exp)} />);
    expect(screen.queryByRole("status")).toBeNull();
    await act(async () => { await vi.advanceTimersByTimeAsync(3.5 * 60_000); });
    expect(screen.getByRole("status")).toHaveTextContent("Session expires in 2 min");
  });
});
