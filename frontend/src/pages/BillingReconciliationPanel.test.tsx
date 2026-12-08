import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import type { BillingApi, ReconciledBilling } from "../api/billing";
import { ApiClientError } from "../api/client";
import { BillingReconciliationPanel } from "./BillingReconciliationPanel";

afterEach(cleanup);
const data: ReconciledBilling = { configured: true, livemode: false, state: {
  binding: { customer_id: "cus_a", subscription_id: "sub_a", price_id: "price_a", plan_id: "paid", period_anchor: "2026-12-01T00:00:00Z", interval: "monthly" },
  version: 7, status: "suspended", reason: "binding-awaits-verification", hold: false, verified_at: null, paid_until: null,
} };
function setup() {
  const methods = { state: vi.fn(async () => data), bind: vi.fn(async () => data), reconcile: vi.fn(async () => data) };
  return { methods, api: methods as unknown as BillingApi };
}
it("shows state without offering writes to a billing reader", async () => {
  const { api, methods } = setup(); render(<BillingReconciliationPanel api={api} canManage={false} />);
  await screen.findByText(/Status: suspended/);
  expect(screen.queryByRole("button", { name: "Reconcile subscription" })).not.toBeInTheDocument();
  expect(methods.reconcile).not.toHaveBeenCalled();
});
it("reconciles the displayed version and never clears a hold implicitly", async () => {
  const { api, methods } = setup(); render(<BillingReconciliationPanel api={api} canManage />);
  const button = await screen.findByRole("button", { name: "Reconcile subscription" });
  await waitFor(() => expect(button).toBeEnabled()); fireEvent.click(button);
  await waitFor(() => expect(methods.reconcile).toHaveBeenCalledExactlyOnceWith({ expected_version: 7, clear_hold: false }));
  await screen.findByRole("status");
});
it("blocks stale or uncertain writes and offers MFA", async () => {
  const { api, methods } = setup(); const onStepUp = vi.fn();
  methods.reconcile.mockRejectedValue(new ApiClientError("MFA", 403, "MFA_REQUIRED", null));
  render(<BillingReconciliationPanel api={api} canManage onStepUp={onStepUp} />);
  const button = await screen.findByRole("button", { name: "Reconcile subscription" });
  await waitFor(() => expect(button).toBeEnabled()); fireEvent.click(button);
  fireEvent.click(await screen.findByRole("button", { name: "Authenticate with MFA" }));
  expect(onStepUp).toHaveBeenCalledOnce(); expect(button).toBeDisabled();
});
it("clears the previous organization's state when the authenticated API changes", async () => {
  const first = setup(); const second = setup(); second.methods.state.mockResolvedValue({ ...data, state: null });
  const view = render(<BillingReconciliationPanel api={first.api} canManage />);
  await screen.findByDisplayValue("cus_a"); view.rerender(<BillingReconciliationPanel api={second.api} canManage />);
  expect(screen.queryByDisplayValue("cus_a")).not.toBeInTheDocument();
  await screen.findByText(/No subscription binding/);
});
