# Real-browser MVP acceptance

The browser workflow runs Chromium against **the actual console and Python API**, with
no intercepted or substituted HTTP responses. It is an isolated **development** fixture:
development identities, in-memory inventory/security evidence and a private disposable
SQLite coordination database. It does not certify a customer's OIDC, production stores,
MFA, network edge, recovery objectives, other browser engines or screen-reader behavior.

## Run it

Install the project Python requirements and the locked frontend dependencies first. Use
a Node version supported by the lockfile and an installed Chromium from the pinned
Playwright dependency:

```powershell
npm --prefix frontend ci
Push-Location frontend
npx playwright install chromium
npm run typecheck:browser
npm run test:browser
Pop-Location
```

The same `npm` commands work in a Linux source checkout. The launcher chooses the
repository `.venv` Python when present, otherwise `python` from PATH. An operator can
explicitly select a trusted interpreter with `ART_BROWSER_PYTHON`. The source fixture
always imports this checkout's `src`, avoiding an editable install of another worktree.

`npm run test:browser` allocates two distinct ephemeral localhost ports, creates a new
UUID directory under ignored `var/browser-acceptance/`, and starts fresh API/Vite child
processes. Existing servers are never reused. A port collision refuses startup rather
than attaching to another service. There is no external API URL parameter. The launcher
discards ambient `ART_*` and `VITE_*` settings before applying its development-only
configuration; no production database, IdP, mounted secret or token is requested.
The API binds only `127.0.0.1`, uses a private fixture database, and disables access logs.
Playwright owns the child process lifecycle; completed runs leave no listening fixtures.

## What the four cases prove

| Case | Real behavior asserted |
| --- | --- |
| Anonymous/viewer and sign-out | Private navigation displays sign-in; anonymous API read is 401; keyboard sign-in succeeds; viewer mutation controls are absent and a direct valid import is refused with 403; sign-out and reload clear private UI; no credential/token storage keys remain. |
| Governed investigation | Inventory preview leaves the API's asset count unchanged; explicit confirmation saves an asset; a foreign organization sees none of it. Observation preview leaves event counts unchanged; explicit submission creates exactly one detection/case and locks repeated submission. Actual evidence, triage, investigation, collector-matched verification, resolution and closure succeed. Export contents match their SHA-256 and contain both linked observations. |
| Viewer mobile | At 390×844 the Operations control stays inside the viewport, document width fits, and keyboard navigation reaches Priorities. |
| Administrator mobile | The same viewport/navigation checks pass for the larger admin menu; keyboard focus scrolls Governance into the single navigation row and activates its actual page. |

The suite uses stable accessible role/name selectors and native keyboard actions.
Application data is synthetic and remains inside the fixture. The suite does not submit
simulated attack payloads, discover infrastructure or make remediation changes.

## Defects found and corrected

The original mobile footer had a fixed 58-pixel height with a three-column grid. Larger
role menus wrapped below the visible viewport; the Operations button reached 875 pixels
in an 844-pixel viewport. Mobile navigation now uses one horizontally scrollable row,
44-pixel minimum hit targets and matching content clearance. Desktop layout is unchanged.

Fast refresh/open and post-ingest actions could also overlap the parent's summary read
with a newly opened inspector, yielding a real `ANALYSIS_BUSY` admission refusal. Every
parent refresh now marks loading synchronously, so stale row actions disappear before
its async reads start. The current investigation stays readable while its parent reloads,
with mutations disabled until that reload releases admission. Two DOM regressions cover
stale detached actions and the post-update mutation guard; the real browser journey
exercises the complete path without artificial sleeps or request mocks.

Export uses the console's **Export verified evidence** button and reads the actual
downloaded fictional JSON, bounded to two MiB. The test checks the digest, originating
asset, closed status, linked observations and filename, then deletes the temporary
download. It exercises the console's bounded GET admission handling while refreshes
complete, instead of racing them with an additional direct export request.

## CI and evidence

`.github/workflows/browser-acceptance.yml` uses pinned checkout/runtime/artifact actions,
read-only repository permissions, a bounded job, one browser worker and no automatic test
retry. It installs the committed npm lock, Chromium's OS dependencies and the real Python
requirements, then runs browser type checking and the journey. The workflow and required
job names are **`browser-acceptance` / `real-browser`**.

Trace, video and screenshot capture are disabled. Only the separate bounded `safe-junit.xml` is uploaded;
Bearer strings, development credentials and JWT-shaped strings are redacted in reports
and forwarded diagnostics. Oversized reports cause failure rather than silently passing.
SQLite files and Playwright's local error contexts are not uploaded. Local reports remain
under the ignored run directory. A private failure report is not an independent security
audit, source authentication or proof of production acceptance.

The raw report is read through one verified descriptor with a byte budget; hard links
and POSIX symbolic links are refused. The sanitized receipt is created exclusively
with owner-only permissions, so existing destinations are never overwritten. Redaction
expansion is bounded too. A failed sanitizer fails the run and never makes the raw
report eligible for upload. Node's built-in tests exercise these boundaries in CI;
the POSIX symlink case is skipped on Windows, where that open flag is unavailable.

Local verification after the mobile/admission fixes: **four real Chromium cases passed**,
plus **224 frontend unit cases across 36 files** (including 17 Operations DOM cases).
Browser type checking, frontend lint/build and npm audit passed. The three Node launcher
files also passed syntax checking; the Python launcher passed Ruff and strict mypy.
Consult the final commit's CI for authoritative integrated results.

The mobile header wraps identity/session controls without widening the document; mobile
checks wait for incident data to render, so a fast Linux response cannot hide overflow
behind an empty loading view. If navigation overlaps another admitted read, Operations
retries one refused GET after a server hint of at most two seconds. Persistent overload,
other errors, long waits and every mutation remain explicit failures; no POST is retried.

The fixture uses Playwright's documented [owned web servers](https://playwright.dev/docs/test-webserver)
and [test configuration](https://playwright.dev/docs/api/class-testconfig); the production
acceptance rehearsal is a separate workflow with its own identity and storage evidence.
