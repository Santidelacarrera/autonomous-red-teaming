import { ApiClient } from "./client";

export interface BillingBinding {
  customer_id: string; subscription_id: string; price_id: string; plan_id: string;
  period_anchor: string; interval: "monthly" | "annual";
}
export interface ReconciledBilling {
  configured: boolean; livemode: boolean;
  state: null | { binding: BillingBinding; version: number; status: "active" | "suspended" | "cancelled";
    reason: string; hold: boolean; paid_until: string | null; verified_at: string | null; };
}
export class BillingApi {
  constructor(private readonly client: ApiClient) {}
  state(): Promise<ReconciledBilling> { return this.client.request("/api/v1/billing/state"); }
  bind(body: BillingBinding & { expected_version: number }): Promise<ReconciledBilling> {
    return this.client.request("/api/v1/billing/binding", this.post(body), "json", 30_000);
  }
  reconcile(body: { expected_version: number; clear_hold: boolean }): Promise<ReconciledBilling> {
    return this.client.request("/api/v1/billing/reconcile", this.post(body), "json", 30_000);
  }
  private post(body: unknown): RequestInit {
    return { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) };
  }
}
