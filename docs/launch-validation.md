# Validation evidence — 2026-12-03

This review changed local source only. No deployment to a public environment, real attack target,
payment provider, Git push or production credentials was used. PostgreSQL, Redis and Keycloak were
disposable local containers created for verification. Development credentials were confined to loopback.

## Completed checks

| Check | Observed result | Local evidence |
|---|---|---|
| Initial backend baseline | 1,268 passed, 174 explicitly skipped | `var/launch-audit/backend.xml`, `var/launch-audit-backend.log` |
| Backend with real PostgreSQL 16 and Redis 7 | 1,466 passed, 10 explicitly skipped; no failures | `var/launch-audit/backend-verified.xml`, `var/launch-audit-backend-verified.log` |
| Real identity provider over verified TLS | 7 passed against disposable Keycloak 26 | `var/launch-audit/keycloak.log` |
| Final backend source, consolidated | 1,476 passed, 2 deliberately skipped; latest actual result per test identity | `var/launch-audit/consolidated-tests.json`, raw JUnit files below |
| Frontend | 163 passed across 30 test files | `var/launch-audit-frontend-final.log` |
| TypeScript + Vite production build | Passed; application bundle approximately 95 KB gzip | `npm run build`; console image build log |
| Frontend lint | Passed, zero warnings allowed | `npm run lint` |
| Ruff and strict mypy | Passed; 318 Python source/test files checked by mypy | `python -m ruff check .`, `python -m mypy .` |
| Bandit | No findings; existing annotation warnings do not represent findings | `python -m bandit -c pyproject.toml -r src -q` |
| Installed Python consistency | No broken requirements | `python -m pip check` |
| Python lock audit | No known vulnerabilities reported | `var/launch-audit/dependency-audit.json` |
| npm lock audit | No known vulnerabilities in any severity | `var/launch-audit/npm-audit.json` |
| Gitleaks history scan | 127 commits scanned, no leaks reported; tool v8.18.4 matching the reproduction script | `var/launch-audit/gitleaks.log` |
| Current-source secret scan | Tracked files and new non-ignored source staged separately, no leaks reported; private ignored files excluded | `var/launch-audit/gitleaks-current-source.log` |
| Offline demo | 16/16 controls held; committed findings digest and four file hashes reproduced | `var/launch-audit/demo/` |
| Audit verification | 13 chained events verified; deleting an event from a copy was detected | `var/launch-audit/demo/audit/verification.txt` |
| Runtime and console image builds | Both passed with the pinned bases and normal security-update settings | `var/launch-audit/runtime-build.log`, `var/launch-audit/console-build.log` |
| Container HTTP smoke | API health and summary, preview without writes, normalized idempotent retry, console HTML/CSP all passed | `var/launch-audit/container-smoke.json` |
| Patched Caddy build and live TLS edge | Compiled successfully; fixed module versions confirmed by `caddy build-info`; verified TLS, private readiness 404, real missing-asset 404, authenticated API proxy and full approval/verification lifecycle passed | `var/launch-audit/console-patched-build.log`, `var/launch-audit/patched-edge-smoke.json` |
| Runtime image scan | Grype v0.119.0 passed the repository's fixable High/Critical gate; 6 Medium, 2 Low, 1 Negligible matches remain under that policy | `var/launch-audit/runtime-scan.json` |
| Original console image scan | Passed only with two existing Go advisory exceptions; this triggered a patched build and exception removal | `var/launch-audit/console-scan.json` |
| Final runtime, no advisory exceptions | Passed: 0 fixable High/Critical; 6 Medium, 2 Low, 1 Negligible remain under the policy | `var/launch-audit/runtime-final-scan.json` |
| Final rebuilt console, no advisory exceptions | Passed: 0 fixable High/Critical; 4 Medium remain under the policy; both formerly waived Go findings eliminated | `var/launch-audit/console-final-scan.json` |

Logs and raw scan reports are ignored local artifacts, not committed fixtures or hosted CI attestations.
They may contain verbose upstream diagnostics and should be reviewed before sharing.

The last complete backend execution initially had one failing deployment assertion: it expected two Docker build stages,
while the patched Caddy adds a third. The test was updated to require three digest-pinned stages, fixed module locks,
checksum verification and offline compilation. All 48 deployment regression cases then passed. The consolidated report
uses that actual rerun for overlapping test identities, retaining the original failed log and both JUnit input hashes;
it does not represent a separate single all-green invocation. The two remaining skips exercise missing-library branches
when boto3/hvac are installed; PostgreSQL, Redis, real OIDC and the optional PostgreSQL BAS campaign were exercised.

## Regression coverage added

- Aggregate counts exceed the visible page size while excluding another tenant. Only paired, successfully
  verified terminal runs enter score averages; zero is a real measurement, unknown stays null, negative
  risk reduction stays negative. PostgreSQL RLS still isolates the aggregate when the WHERE filter is removed.
- Inventory preview is read-only, forbids foreign references, and returns stable generated IDs for commit/retry.
  The console requires explicit commit, invalidates edited previews and preserves normalized payloads after failures.
- Timed-out and disconnected analysis requests retain their capacity until the real work finishes. One tenant
  cannot occupy every slot; admission also bounds asynchronous preparation before loading snapshots.
- Duplicate framing/identity headers and malformed or enormous Content-Length values fail safely. Unhandled
  failures have correlated generic envelopes and security headers without leaking exception messages.
- The API client preserves native Headers, retains PDF Accept negotiation, centralizes session credentials,
  rejects unsafe destinations/redirects, forwards caller cancellation and exposes bounded retry guidance.
- Financial inputs reject booleans, float money, NaN/infinity, negative values and excessive precision. Tests
  cover discounts, payment fees, support, upward break-even rounding, negative contribution, unknown/zero
  churn, impossible margin targets, usage stress, no customers and extreme accepted decimal values.
- Administrators alone may calculate an economics scenario; the endpoint does not create runs. Features
  are unavailable before a subscription's activation date.

## Security scan qualifications

The image gate uses `only-fixed: true`, as before this review. Passing it does not mean no vulnerabilities:
unfixed/unknown matches remain in `ignoredMatches` of the raw JSON. The obsolete Python CVE-2026-82049
exception was removed after checking the [upstream 3.13 backport](https://github.com/python/cpython/pull/157192);
the runtime scan did not report that CVE even among ignored matches. The runtime scan began before that
unused exception was removed; its removal cannot expose a previously suppressed match in that report.

The original Caddy 2.11.9 binary contained `github.com/klauspost/compress v1.20.1` and `golang.org/x/net v0.60.0`.
The [Go compress advisory](https://pkg.go.dev/vuln/GO-2026-6865) and
[Go x/net advisory](https://pkg.go.dev/vuln/GO-2026-6860) identify fixed versions `v1.20.2` and `v0.62.0`.
`Dockerfile.console` now builds Caddy with those versions using the documented standard entrypoint and checksum-locked
module graph in `deploy/console/`. The actual compiled versions and a verified local TLS/proxy/lifecycle smoke were checked.
Both Go exceptions and the obsolete Python exception have been removed: `.grype.yaml` now has `ignore: []`.
Both final scans loaded that exception-free configuration, used the current 2026-12-03 vulnerability database,
and exited 0. There are still 217 runtime and 6 console ignored matches from the scanner's ordinary unfixed/unknown
and package policies; these have not been presented as fixed. Raw reports retain those findings.

The HTTP smokes used the explicit **development** API composition inside a hardened runtime container, the
static console Caddyfile, and then the rebuilt Caddy TLS edge with an isolated internal CA. They prove those functions
and runtime flags, not production OIDC wiring, publicly trusted TLS or production recovery. The console builds used
public placeholder OIDC settings, not a real production client.

## Reproducing the source checks

From the existing Windows environment:

```powershell
.\.venv\Scripts\python.exe -m ruff check .
.\.venv\Scripts\python.exe -m mypy .
.\.venv\Scripts\python.exe -m pytest -q -rs
npm --prefix frontend test -- --maxWorkers=4
npm --prefix frontend run build
npm --prefix frontend run lint
.\.venv\Scripts\python.exe -m bandit -c pyproject.toml -r src -q
.\.venv\Scripts\python.exe -m pip_audit -r requirements.lock
npm --prefix frontend audit
```

Real service coverage additionally requires `ART_PG_TEST_DSN`, `ART_REDIS_TEST_URL`, the development Keycloak
and its `ART_OIDC_KEYCLOAK_CA`. The optional BAS PostgreSQL campaign uses a **separate disposable database**
via `ART_BAS_TEST_POSTGRES_DSN`; it never points at production data. Tests explicitly report missing services
as skipped, not passed. The existing clean reproduction and hosted CI instructions remain in
[reproducibility.md](reproducibility.md).

Production/commercial acceptance criteria are maintained in [commercial-readiness.md](commercial-readiness.md).
