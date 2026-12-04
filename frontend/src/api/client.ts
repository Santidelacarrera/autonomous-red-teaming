import type { ApiEnvelopeError } from "./types";

export class ApiClientError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly code: string,
    readonly requestId: string | null,
    readonly retryAfterSeconds: number | null = null,
  ) {
    super(message);
  }

  // Only this code means "not persisted / not configured"; other 409s (RUN_CONFLICT, INCIDENT_STATE...) are real errors.
  get isPendingResult(): boolean { return this.code === "RESULT_NOT_AVAILABLE"; }
}

export class ApiClient {
  constructor(
    private readonly baseUrl: string,
    private readonly token: () => string | null,
    private readonly onRequestId?: (requestId: string | null) => void,
    private readonly onAuthenticationFailure?: () => void,
  ) {}

  async request<T>(path: string, init: RequestInit = {}, parse: "json" | "blob" = "json", timeoutMs = 10_000): Promise<T> {
    // Only the configured API is a credential destination. A protocol-relative path
    // could otherwise turn an accidentally untrusted identifier into a token leak.
    if (!path.startsWith("/api/v1/") || path.includes("\\") || /[\r\n]/.test(path)) {
      throw new ApiClientError("Invalid API path.", 0, "INVALID_API_PATH", null);
    }
    const controller = new AbortController();
    const abortFromCaller = () => controller.abort();
    if (init.signal?.aborted) controller.abort();
    else init.signal?.addEventListener("abort", abortFromCaller, { once: true });
    const timeout = globalThis.setTimeout(() => controller.abort(), timeoutMs);
    const requestId = createRequestId();
    try {
      const token = this.token();
      const headers = new Headers(init.headers);
      if (!headers.has("Accept")) headers.set("Accept", "application/json");
      headers.set("X-Request-ID", requestId);
      // Credentials always come from the active session, never from a caller override.
      headers.delete("Authorization");
      if (token) headers.set("Authorization", `Bearer ${token}`);
      const response = await fetch(`${this.baseUrl}${path}`, {
        ...init,
        signal: controller.signal,
        headers,
        credentials: "omit",
        redirect: "error",
        cache: "no-store",
        referrerPolicy: "no-referrer",
      });
      if (!response.ok) {
        const payload = await response.json().catch(() => null) as ApiEnvelopeError | null;
        const responseRequestId = response.headers.get("X-Request-ID") ?? payload?.error?.request_id ?? null;
        this.onRequestId?.(responseRequestId);
        if (response.status === 401) this.onAuthenticationFailure?.();
        throw new ApiClientError(
          payload?.error?.message ?? "The API request could not be completed.",
          response.status,
          payload?.error?.code ?? "API_REQUEST_FAILED",
          responseRequestId,
          parseRetryAfter(response.headers.get("Retry-After")),
        );
      }
      this.onRequestId?.(response.headers.get("X-Request-ID"));
      if (response.status === 204) return undefined as T;
      // await inside the try so a body-parse failure is mapped below and the timeout covers the body read.
      return await (parse === "blob" ? response.blob() : response.json()) as T;
    } catch (error: unknown) {
      if (error instanceof ApiClientError) throw error;
      const code = controller.signal.aborted
        ? init.signal?.aborted ? "REQUEST_CANCELLED" : "REQUEST_TIMEOUT"
        : "NETWORK_UNAVAILABLE";
      throw new ApiClientError("The Command Center could not reach the API.", 0, code, null);
    } finally {
      globalThis.clearTimeout(timeout);
      init.signal?.removeEventListener("abort", abortFromCaller);
    }
  }
}

function parseRetryAfter(value: string | null): number | null {
  if (value === null || !/^\d{1,6}$/.test(value)) return null;
  return Math.min(Number(value), 86_400);
}

function createRequestId(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") return crypto.randomUUID();
  return `ui-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
}
