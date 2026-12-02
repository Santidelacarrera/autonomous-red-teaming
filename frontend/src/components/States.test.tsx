import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { ApiClientError } from "../api/client";
import { ErrorState } from "./States";

describe("ErrorState", () => {
  afterEach(cleanup);

  it("explains a pending result without portraying it as data", () => {
    render(<ErrorState error={new ApiClientError("pending", 409, "RESULT_NOT_AVAILABLE", "request-1")} />);
    expect(screen.getByRole("status")).toHaveTextContent(/Not available yet/);
  });

  it("does not mistake another 409 for a pending result", () => {
    render(<ErrorState error={new ApiClientError("conflict", 409, "INCIDENT_STATE", "request-1")} />);
    expect(screen.queryByText(/Not available yet/)).toBeNull();
    expect(screen.getByRole("alert")).toHaveTextContent(/conflict \(INCIDENT_STATE\)/);
  });

  it("shows the server safe message and code for quota, expiry and validation errors", () => {
    const { rerender } = render(<ErrorState error={new ApiClientError("Monthly quota exhausted.", 402, "QUOTA_EXCEEDED", "request-3")} />);
    expect(screen.getByRole("alert")).toHaveTextContent("Monthly quota exhausted. (QUOTA_EXCEEDED) Request ID: request-3");
    rerender(<ErrorState error={new ApiClientError("Approval window has expired.", 410, "APPROVAL_EXPIRED", null)} />);
    expect(screen.getByRole("alert")).toHaveTextContent("Approval window has expired. (APPROVAL_EXPIRED)");
    rerender(<ErrorState error={new ApiClientError("Invalid scenario.", 422, "VALIDATION_ERROR", null)} />);
    expect(screen.getByRole("alert")).toHaveTextContent("Invalid scenario.");
    rerender(<ErrorState error={new Error("internal stack detail")} />);
    expect(screen.getByRole("alert")).toHaveTextContent(/safe API error/);
    expect(screen.queryByText(/internal stack detail/)).toBeNull();
  });

  it("exposes a safe correlation identifier for API failures", () => {
    render(<ErrorState error={new ApiClientError("denied", 403, "AUTHORIZATION_DENIED", "request-2")} />);
    expect(screen.getByText(/Request ID: request-2/)).toBeInTheDocument();
  });

  it("distinguishes expired authentication and rate limiting", () => {
    const { rerender } = render(<ErrorState error={new ApiClientError("expired", 401, "AUTHENTICATION_REQUIRED", null)} />);
    expect(screen.getByText(/Authentication is required or has expired/)).toBeInTheDocument();
    rerender(<ErrorState error={new ApiClientError("limited", 429, "RATE_LIMIT_EXCEEDED", null)} />);
    expect(screen.getByText(/rate limit exceeded/)).toBeInTheDocument();
  });
});
