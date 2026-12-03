# Command Center frontend

`frontend/` is a React + TypeScript + Vite interface for the Autonomous Red
Teaming simulator. It is an API-only client: it does not read SQLite, Neo4j,
LangGraph state, local backend files, or execute graph queries in the browser.

## Run locally

Start the API in one terminal with its development composition:

```powershell
$env:ART_ENV = "development"
python -m uvicorn art_sim.api.main:app --host 127.0.0.1 --port 8080
```

Then start the interface in another terminal:

```powershell
Set-Location frontend
npm ci
npm run dev
```

By default, Vite proxies `/api` and `/health` to `http://127.0.0.1:8080`.
This avoids adding a broad CORS policy to the API. Set `VITE_BACKEND_URL` to
change the development proxy target. In a deployed environment, use a same-origin
reverse proxy or configure an explicit allow-list at the API boundary.

`VITE_API_BASE_URL` is optional. Leave it empty for the local proxy; set it to
the same-origin API prefix when the frontend is served behind a reverse proxy.
`VITE_POLL_INTERVAL_MS` controls refreshes for active runs and is clamped to a
minimum of three seconds.

## Authentication and authorization

Every application route is protected by `AuthProvider`. A 401 expires the in-memory
session; a 403 renders a permission-specific state without revealing backend details.
The shell displays the verified subject, roles and authentication strength and supports
audited logout. The admin-only Security view reads non-sensitive posture and typed events from the API.

### OIDC sign-in (production builds)

Builds with `VITE_AUTH_MODE=oidc` (the default outside `vite dev`) use the browser adapter in
`src/auth/oidc.ts`: Authorization Code + PKCE (S256) with WebCrypto and no extra dependency. It is
wired in `App.tsx` when `VITE_OIDC_ISSUER` and `VITE_OIDC_CLIENT_ID` are set; otherwise the login page
shows "OIDC adapter not configured" with a disabled button. Register the console at the IdP as a
public client (no client secret) and list the redirect URI as both a redirect and a post-logout URI.

| Variable | Purpose |
| --- | --- |
| `VITE_OIDC_ISSUER` | Issuer URL. Discovery is fetched from `<issuer>/.well-known/openid-configuration` and its `issuer` must equal this value exactly; endpoints must be HTTPS (plain HTTP only for loopback). |
| `VITE_OIDC_CLIENT_ID` | Public client id. |
| `VITE_OIDC_SCOPE` | Optional, default `openid profile email`. |
| `VITE_OIDC_REDIRECT_URI` | Optional, default `<origin>/`. |
| `VITE_OIDC_STEP_UP_ACR` | Optional `acr_values` sent with step-up sign-in; the value is IdP-specific. |
| `VITE_OIDC_AUDIENCE` | Optional API audience, sent as `audience` on the authorize request. Required for Auth0, which otherwise issues an access token without the API audience (every `/api/v1/identity` call then returns 401). Use the same value as `ART_OIDC_AUDIENCE`. |

Token requirements. The console uses the **access token** as the API bearer, and the backend rejects it
unless it carries (a) the API audience (`ART_OIDC_AUDIENCE`; Keycloak needs an audience mapper, Auth0
needs `VITE_OIDC_AUDIENCE`, Entra/Okta need the API registered as the token resource), (b) the
organization claim named by `ART_OIDC_ORGANIZATION_CLAIM` (default `org_id`; a single-tenant deployment
may set `ART_OIDC_DEFAULT_ORGANIZATION` instead), (c) a `roles` claim (a string or list of API role
names; `role` is accepted as a fallback), and, if step-up is used, the claim configured in
`ART_OIDC_MFA_CLAIM` / `ART_OIDC_MFA_VALUES`. The access-token lifetime must not exceed
`ART_OIDC_MAX_TOKEN_LIFETIME_SECONDS` (default 3600). Recommended: 30-60 minutes. The console does not
refresh tokens: when the token expires the next API call returns 401 and the user is signed out. The
console shows a "Session expires in N min" notice during the last two minutes (read from the token's `exp`, for display only) and keeps the approval rationale being typed in `sessionStorage` (never tokens)
so it is restored after signing in again; logout clears it. `deploy/dev-idp/realm-art.json` defines a
ready-made `art-sim-console` public client for local development.

Flow: `state`, `nonce` and the PKCE verifier come from `crypto.getRandomValues`; only the
verifier, nonce and current route are kept in `sessionStorage` under the `state`, and that entry is
removed as soon as the redirect returns. The returned `state` must match a stored request, `?code&state`
are stripped from the URL with `history.replaceState` before the code is exchanged, and the token
endpoint is called with `application/x-www-form-urlencoded`. The `nonce` claim of the `id_token` is
checked (decoded only). The access token lives in React memory, never in `localStorage`, and is still
validated by the backend through `/api/v1/identity` (signature, issuer, audience, expiry, MFA claims);
a page reload therefore signs in again, silently when the IdP session is alive. Logout calls
`/api/v1/logout` and then the IdP `end_session_endpoint` (with an in-memory `id_token_hint`) when it
is advertised.

Step-up: when the server answers an approval with `403 MFA_REQUIRED`, the approval UI (simulation approval and Mesh) shows **Sign in again with MFA**, which restarts the flow with `max_age=0` (and
`acr_values` when `VITE_OIDC_STEP_UP_ACR` is set). The new token replaces the old one only after the
backend verifies it.

The production Content-Security-Policy meta tag (`frontend/csp.ts`, injected by `vite build`) sets
`connect-src` to `'self'` plus the origins of `VITE_OIDC_ISSUER` and `VITE_API_BASE_URL` when set. The
IdP token and end-session endpoints must live on the issuer origin (or the API must be same-origin);
serve an adjusted CSP header if your IdP uses a different origin. `frontend/.env.example` lists every
variable. All `VITE_*` values are public.

### Development sign-in

`VITE_AUTH_MODE=development` (the default under `vite dev`; it works in any build that sets it)
shows the local dev login, which supplies the development bearer-token format:

```text
Authorization: Bearer development:<viewer|operator|admin|platform_admin>:<subject>
```

It is validated through `/api/v1/identity`, remains in React memory only, and is never written to
local storage, session storage, URLs, logs, or source control. The backend rejects this token
format outside its development profile, so such a build cannot sign in against production.

`viewer` can inspect; `operator` and `admin` can create a configured scenario and submit the existing
simulation-workflow approval decision.

## Governance page

View at `#/governance`. The compliance section needs `compliance:read`, which only `platform_admin`
holds (not `admin`); the billing section needs `billing:read` (`admin`). A role with neither sees a
permission state. It shows control-evidence status per
framework with the report disclaimers and the "tests exist, not proven run" notice, plus plan, usage and
a non-binding invoice preview (an unpriced plan reads "not configured", never 0; the in-memory ledger is
flagged as volatile). A `409` from either endpoint renders "not configured on this deployment".

## Data and safety model

The interface renders only values returned by the versioned FastAPI endpoints.
Dashboard metrics are explicitly scoped to the current bounded API page; no
global totals are inferred. Scenario choices come from `GET /api/v1/scenarios`.
Run creation uses the existing idempotency header. Detail polling covers `CREATED`,
`RUNNING`, `WAITING_APPROVAL`, and `RESUMING`, and stops automatically on every terminal
state or component unmount. Network and `429` failures use bounded backoff; `401` expires
the in-memory session and `403` stops polling with a permission state. Result endpoints
return `409` until `SUCCEEDED`; the UI shows **Not available yet**, never an empty or
fabricated attack path, blast radius, remediation, verification, or report.

Authorized operators receive a cancellation control only for active states. It requires
explicit confirmation and calls the cooperative backend endpoint; it cannot terminate a
process or execute infrastructure actions. `CANCELLED` is terminal and stops polling.
Admins with `audit:read` can view the API's safe lifecycle timeline. Worker owner IDs,
fencing internals, and raw audit metadata are not exposed to the browser.

Remediation surfaces are labelled **PROPOSED REMEDIATION · SIMULATION ONLY**.
The UI has no infrastructure action, apply, deploy, attack, exploit, Terraform,
OpenTofu, `kubectl`, AWS, or Kubernetes control. Approval is only the durable
HITL gate already provided by the API for the simulated workflow.

## Structure and validation

```text
frontend/src/
  api/          centralized typed HTTP boundary
  components/   reusable shell, states, table, cards and result panel
  pages/        dashboard, inventory, creation and run detail
  utils/        presentation-only formatting helpers
  test/         Vitest setup
```

```powershell
Set-Location frontend
npm run lint
npm run typecheck
npm test
npm run build
npm audit --audit-level=high
```

The CI workflow runs these checks in addition to backend Ruff, Mypy, pytest,
dependency audit, wheel build, and Gitleaks.

## Choke points tab

The run detail page has a **Choke points** tab backed by `GET /api/v1/simulations/{run_id}/exposure`
(`attack_path:read`). It always shows the data source (`shadow-scenario-fixture`), the methodology
(ordinal ease index, not a probability) and any analysis notes; it ranks mitigations by risk
reduction and shows residual risk, remaining alternative routes and the betweenness rank next to the
real reduction. Mitigation cost/time that the operator has not supplied render as "not available",
never as zero. Errors reuse the shared state components (403/409/429 handling).
