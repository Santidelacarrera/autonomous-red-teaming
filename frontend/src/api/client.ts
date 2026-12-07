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
    if (!isApiPath(path)) {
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
        const headerRequestId = response.headers.get("X-Request-ID");
        if (headerRequestId !== null) this.onRequestId?.(headerRequestId);
        // Authentication is decided by the status, even if the body is delayed or malformed.
        if (response.status === 401) this.onAuthenticationFailure?.();
        const payload = await response.json().catch(() => null) as ApiEnvelopeError | null;
        const field = (value: unknown): string | null => typeof value === "string" && value.length <= 4096 ? value : null;
        const responseRequestId = headerRequestId ?? field(payload?.error?.request_id);
        if (headerRequestId === null) this.onRequestId?.(responseRequestId);
        throw new ApiClientError(
          field(payload?.error?.message) ?? "The API request could not be completed.",
          response.status,
          field(payload?.error?.code) ?? "API_REQUEST_FAILED",
          responseRequestId,
          parseRetryAfter(response.headers.get("Retry-After")),
        );
      }
      this.onRequestId?.(response.headers.get("X-Request-ID"));
      if (response.status === 204) return undefined as T;
      // await inside the try so a body-parse failure is mapped below and the timeout covers the body read.
      if (parse === "blob") return await response.blob() as T;
      try { return await response.json() as T; }
      catch (error: unknown) {
        if (controller.signal.aborted) throw error;
        throw new ApiClientError("The API returned an unreadable response.", response.status, "INVALID_API_RESPONSE", response.headers.get("X-Request-ID"));
      }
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

function isApiPath(path: string): boolean {
  const hasControls = (value: string) => Array.from(value).some((character) => character.charCodeAt(0) <= 32 || character.charCodeAt(0) === 127);
  if (!path.startsWith("/api/v1/") || path.includes("\\") || path.includes("#") || hasControls(path)) return false;
  try {
    return path.split("?", 1)[0].split("/").every((segment) => {
      const decoded = decodeURIComponent(segment);
      return decoded !== "." && decoded !== ".." && !decoded.includes("\\") && !decoded.includes("/") && !hasControls(decoded);
    });
  } catch { return false; }
}

function parseRetryAfter(value: string | null): number | null {
  if (value === null || !/^\d{1,6}$/.test(value)) return null;
  return Math.min(Number(value), 86_400);
}

function createRequestId(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") return crypto.randomUUID();
  return `ui-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
}
