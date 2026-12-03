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
    expect(screen.getByRole("alert")).toHaveTextContent(/approval window expired.*rejected automatically.*\(APPROVAL_EXPIRED\)/);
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

  it("shows a curated step-up message for MFA_REQUIRED and the safe message for other curated 403 codes", () => {
    const { rerender } = render(<ErrorState error={new ApiClientError("Step-up (MFA) authentication is required for this action", 403, "MFA_REQUIRED", "request-4")} />);
    expect(screen.getByRole("alert")).toHaveTextContent(/Step-up sign-in \(MFA\) is required.*MFA_REQUIRED.*Request ID: request-4/);
    rerender(<ErrorState error={new ApiClientError("The asset is not inside your authorised scope", 403, "MESH_OUT_OF_SCOPE", null)} />);
    expect(screen.getByRole("alert")).toHaveTextContent("The asset is not inside your authorised scope (MESH_OUT_OF_SCOPE)");
    rerender(<ErrorState error={new ApiClientError("Forbidden", 403, "FORBIDDEN", null)} />);
    expect(screen.getByRole("alert")).toHaveTextContent(/do not have permission/);
  });

  it("shows curated messages for the approval and cancellation gate codes and any 410", () => {
    const { rerender } = render(<ErrorState error={new ApiClientError("raw", 409, "APPROVAL_STATE_CONFLICT", "r1")} />);
    expect(screen.getByRole("alert")).toHaveTextContent(/already decided or the run changed state.*\(APPROVAL_STATE_CONFLICT\) Request ID: r1/);
    rerender(<ErrorState error={new ApiClientError("raw", 409, "APPROVAL_BLOCKED", null)} />);
    expect(screen.getByRole("alert")).toHaveTextContent(/blocked this proposal.*reject it/);
    rerender(<ErrorState error={new ApiClientError("raw", 409, "CANCELLATION_NOT_CONFIGURED", null)} />);
    expect(screen.getByRole("alert")).toHaveTextContent("Cancellation is not configured on this deployment. (CANCELLATION_NOT_CONFIGURED)");
    rerender(<ErrorState error={new ApiClientError("raw", 410, "SOMETHING_GONE", null)} />);
    expect(screen.getByRole("alert")).toHaveTextContent(/no longer valid because it expired.*\(SOMETHING_GONE\)/);
  });
});
