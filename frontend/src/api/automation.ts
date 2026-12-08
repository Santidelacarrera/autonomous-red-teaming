import { ApiClient, ApiClientError } from "./client";
import { UUID_PATTERN } from "../utils/telemetry";

export interface AutomationSchedule {
  kind: "schedule"; job_id: string; scenario_id: string; interval_minutes: number; next_due: string;
  enabled: boolean; version: number; occurrence_id: string | null; occurrence_due: string | null;
  attempts: number; last_error: string | null;
}
export interface SchedulePage { items: AutomationSchedule[]; scenarios: string[]; durable: boolean; limit: number; }
export interface NotificationDraft {
  destination_id: string; kind: "incident" | "simulation" | "test"; reference_id: string;
  status: "open" | "investigating" | "resolved" | "closed" | "succeeded" | "failed" | "test"; event_id: string;
}
export interface NotificationDelivery {
  kind: "notification"; job_id: string; notification: NotificationDraft; created_at: string; next_due: string;
  enabled: boolean; version: number; attempts: number; state: "pending" | "delivered" | "failed"; last_error: string | null;
}
const ROOT = "/api/v1/automation";
const json = (method: string, body: unknown): RequestInit => ({ method, headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
export class AutomationApi {
  constructor(private readonly client: ApiClient) {}
  schedules(): Promise<SchedulePage> { return this.client.request(`${ROOT}/schedules`); }
  create(body: { scenario_id: string; interval_minutes: number; next_due: string; enabled: boolean }): Promise<AutomationSchedule> { return this.client.request(`${ROOT}/schedules`, json("POST", body)); }
  update(id: string, body: { expected_version: number; enabled: boolean; interval_minutes: number }): Promise<AutomationSchedule> {
    if (!UUID_PATTERN.test(id)) throw new ApiClientError("Invalid schedule identifier.", 0, "INVALID_SCHEDULE_ID", null);
    return this.client.request(`${ROOT}/schedules/${id.toLowerCase()}`, json("PATCH", body));
  }
  runDue(): Promise<Record<string, number>> { return this.client.request(`${ROOT}/run-due`, { method: "POST" }, "json", 30_000); }
  destinations(): Promise<{ items: { destination_id: string }[] }> { return this.client.request(`${ROOT}/destinations`); }
  deliveries(): Promise<{ items: NotificationDelivery[]; durable: boolean; limit: number }> { return this.client.request(`${ROOT}/deliveries`); }
  queue(body: NotificationDraft): Promise<NotificationDelivery> { return this.client.request(`${ROOT}/notifications`, json("POST", body)); }
  deliver(): Promise<Record<string, number>> { return this.client.request(`${ROOT}/deliver`, { method: "POST" }, "json", 30_000); }
}
