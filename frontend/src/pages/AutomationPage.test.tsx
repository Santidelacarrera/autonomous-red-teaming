import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import type { AutomationApi } from "../api/automation";
import { ApiClientError } from "../api/client";
import { AutomationPage } from "./AutomationPage";

afterEach(cleanup);
function setup() {
  const methods = {
    schedules: vi.fn(async () => ({ items: [], scenarios: ["shadow-demo"], durable: true, limit: 100 })),
    destinations: vi.fn(async () => ({ items: [{ destination_id: "ops" }] })),
    deliveries: vi.fn(async () => ({ items: [], durable: true, limit: 100 })),
    runDue: vi.fn(async () => ({ dispatched: 1 })),
    deliver: vi.fn(async () => ({ delivered: 1 })),
  };
  return { methods, api: methods as unknown as AutomationApi };
}
it("keeps a viewer read-only and never fetches private destination configuration", async () => {
  const { api, methods } = setup(); render(<AutomationPage api={api} canCreate={false} canNotify={false} />);
  await screen.findByText("No schedules.");
  expect(methods.destinations).not.toHaveBeenCalled(); expect(methods.deliveries).not.toHaveBeenCalled();
  expect(screen.queryByRole("button", { name: "Run due schedules" })).not.toBeInTheDocument();
});
it("requires an explicit click for schedule execution and notification delivery", async () => {
  const { api, methods } = setup(); render(<AutomationPage api={api} canCreate canNotify />);
  const run = await screen.findByRole("button", { name: "Run due schedules" });
  await waitFor(() => expect(run).toBeEnabled());
  expect(methods.runDue).not.toHaveBeenCalled(); expect(methods.deliver).not.toHaveBeenCalled();
  fireEvent.click(run); await waitFor(() => expect(methods.runDue).toHaveBeenCalledTimes(1));
  const send = screen.getByRole("button", { name: "Send due notifications" });
  await waitFor(() => expect(send).toBeEnabled()); fireEvent.click(send);
  await waitFor(() => expect(methods.deliver).toHaveBeenCalledTimes(1));
});
it("offers MFA when execution requires stronger authentication", async () => {
  const { api, methods } = setup(); const stepUp = vi.fn();
  methods.runDue.mockRejectedValue(new ApiClientError("MFA", 403, "MFA_REQUIRED", null));
  render(<AutomationPage api={api} canCreate canNotify={false} onStepUp={stepUp} />);
  const run = await screen.findByRole("button", { name: "Run due schedules" });
  await waitFor(() => expect(run).toBeEnabled()); fireEvent.click(run);
  fireEvent.click(await screen.findByRole("button", { name: "Authenticate with MFA" }));
  expect(stepUp).toHaveBeenCalledOnce(); expect(methods.runDue).toHaveBeenCalledOnce();
});
