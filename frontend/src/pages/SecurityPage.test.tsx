import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { ApiClientError } from "../api/client";
import type { SimulationApi } from "../api/simulations";
import type { SecurityStatus } from "../api/types";
import { SecurityPage } from "./SecurityPage";

const status: SecurityStatus = {
  environment: "production", authentication_provider: "oidc", mfa_required_for_sensitive_actions: true,
  rate_limiting: "enabled", audit_logging: "enabled", cors_origins_configured: 1, metrics: {},
  recent_events: [{ event_id: "e1", event_type: "authz.denied", result: "denied", subject: "alice", request_id: "req-evt-1", timestamp: "2026-01-01T00:00:00Z" }],
} as unknown as SecurityStatus;

afterEach(cleanup);

describe("SecurityPage", () => {
  it("lists recent security events", async () => {
    render(<SecurityPage api={{ securityStatus: () => Promise.resolve(status) } as unknown as SimulationApi} />);
    expect(await screen.findByText("authz.denied")).toBeInTheDocument();
    expect(screen.getByText("req-evt-1")).toBeInTheDocument();
    expect(screen.getByText("OIDC")).toBeInTheDocument();
  });

  it("shows a permission error when the API answers 403", async () => {
    const api = { securityStatus: () => Promise.reject(new ApiClientError("no", 403, "AUTHORIZATION_DENIED", "req-403")) } as unknown as SimulationApi;
    render(<SecurityPage api={api} />);
    expect(await screen.findByRole("alert")).toHaveTextContent(/do not have permission/);
  });
});
