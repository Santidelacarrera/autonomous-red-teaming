# MVP collector: cycles 11–15

This is a file ingestion tool for observations exported from an authorized source. It does not discover targets, probe systems, install an agent, claim an EDR/cloud connector exists, execute playbooks, or independently verify compromise or remediation. A successful receipt means the API accepted observations or recognized their existing IDs.

## Cycle 11: an operator can prepare a bounded, typed export

Gap: the API accepted typed batches, but operators had no local way to validate a larger export or split it without changing observation IDs.

Implemented `art_sim.collector.input`: one UTF-8 JSON object with an `events` array, 1–10,000 events, maximum 16 MiB. Each entry follows `TelemetryEvent`; unrecognized fields, duplicate JSON field names, nonfinite JSON values and duplicate UUIDs anywhere in the file fail before network access. An individual API batch remains at most 100 events and 60,000 serialized UTF-8 bytes, below the API's 65,536-byte body limit. Existing UUIDs and array order are preserved. Whitespace and JSON key order do not change the normalized source digest.

Example shape (replace UUIDs with a stable exported event ID and an asset already in this tenant's inventory, and use the observation's actual UTC timestamp):

```json
{
  "events": [{
    "event_id": "c21154ab-b383-42a3-8c71-3596d4542188",
    "asset_id": "fe9ac707-f1fa-42d3-979e-3c94b79fecb9",
    "occurred_at": "2026-12-04T12:00:00Z",
    "source": "approved-export",
    "category": "configuration",
    "control": "public_access",
    "configuration_state": "insecure",
    "severity": "high",
    "evidence_refs": ["export:access-controlled-observation-reference"]
  }]
}
```

`category` is `authentication`, `configuration`, `vulnerability` or `verification`. Configuration entries need a control and configuration state; vulnerability entries need a vulnerability UUID. Use access-controlled evidence references, never passwords, bearer credentials or raw log contents. Tenant and collector identity come from verified authentication, not fields in this file. Asset membership, observation age, source evidence and other server policy still require API validation; local validation alone does not promise acceptance.

## Cycle 12: one authenticated API origin, bounded wire behavior

Gap: an ad hoc HTTP upload could leak a bearer credential through HTTP, redirects, environment proxies, response cookies or diagnostics.

Implemented `CollectorClient` with verified HTTPS and an optional trusted CA bundle. Plain HTTP is accepted only for literal `localhost` or a loopback IP for local development. The configured origin cannot contain credentials, paths, queries or fragments. The only routes are `GET /api/v1/telemetry/identity` and `POST /api/v1/telemetry/events`; no redirect following, environment proxy loading, cookie propagation or arbitrary probes occur. Responses must be uncompressed JSON at most 65,536 bytes, with no repeated fields/nonfinite values and a strict complete receipt. Bearer credentials come from the environment or a mounted secret file, never a value supplied as a CLI argument.

Production requires the existing configured OIDC authenticator and a collector-role identity. The identity endpoint attests only its own `organization_id` and opaque `collector_id`; it does not reveal another tenant or a raw subject/issuer. The development bearer syntax used in tests is disabled outside the explicit development authenticator and is not a production credential mechanism.

## Cycle 13: validation by default, explicit delivery and durable resume

Gap: restarting an upload could accidentally skip events, cross a tenant boundary or overwrite an input/secret file.

Run from the repository root in PowerShell:

```powershell
$env:PYTHONPATH = (Resolve-Path src).Path
.venv\Scripts\python.exe scripts/ingest_security_events.py .\operator-data\events.json --dry-run
```

This is also the default without `--dry-run`: no network access or credential is needed. It prints only counts and normalized digests. To send, supply a real API origin, separate checkpoint and a collector bearer secret already provisioned through your identity system:

```powershell
.venv\Scripts\python.exe scripts/ingest_security_events.py .\operator-data\events.json --send --api https://api.example.com --checkpoint .\operator-data\events.checkpoint.json --token-file .\operator-secrets\collector-token
```

Alternatively omit `--token-file` to read `ART_COLLECTOR_TOKEN`, or select a variable name using `--token-env ART_COLLECTOR_TOKEN`. Do not put the secret value in the command. `python -m art_sim.collector.cli` exposes the same command. Use `--help` for options. A custom CA bundle is accepted using `--ca-file`; TLS verification stays enabled.

Keep input, secret and checkpoint in operator-owned directories with restrictive OS permissions. The tool rejects direct/symlink/hardlink aliases between input, checkpoint, secret and CA bundle. Checkpoints contain normalized input/batch digests, API origin, the server-attested organization/collector, confirmed batch cursor and accepted/duplicate counts; they contain no bearer secret or source observation contents. The checkpoint is small, locally trusted operational state, not a signed server assertion or proof that a source was truthful. Do not manually increase its cursor.

The checkpoint binds the entire normalized input, deterministic batch manifest, target origin and authenticated principal. Resume with the same input, target and checkpoint. Rotated bearer credentials work when the verified tenant and collector principal remain the same; another tenant/principal or changed export is rejected without overwriting existing state. A separate export needs a separate checkpoint. Replaying the same original IDs with a new checkpoint is safer than manually editing one.

Each cursor update writes a temporary file in the same directory, flushes/fsyncs it and atomically replaces the checkpoint. A sibling `.lock` prevents concurrent delivery and is removed on normal completion or handled exceptions. After an abrupt process/machine failure, first verify the owning process has stopped before removing a stale lock; the collector deliberately never steals it. POSIX temporary-file/lock modes are private; on Windows configure the directory ACL. Keep checkpoints/input outside source control and shared web directories.

## Cycle 14: no skipped work after ambiguous delivery

Gap: a timeout or a crash after server commit could lose delivery tracking, while unlimited retries could overload the API.

POST retries reuse identical event UUIDs, body bytes and logical request ID. A checkpoint advances only when a valid receipt accounts for the entire batch (`accepted + duplicates == sent`). Lost acknowledgements, malformed/incomplete responses, timeout and local checkpoint-write failure preserve the last confirmed cursor. Replaying that batch asks the existing API's immutable-event/idempotency checks to recognize duplicates; it does not invent new IDs or silently discard rejected events. Receipts count ingestion, not independent proof of remediation. Earlier confirmed batches may remain committed when a later batch fails; delivery of a whole multi-batch file is not an atomic transaction.

Defaults: 2.1 seconds between batch starts, three attempts per logical request (configurable 1–5), a 30-second deadline including retries (maximum 60) and a 900-second whole-run budget (maximum 3,600). The run budget is adjustable with `--run-seconds`; reaching it is an expected resumable stop for large or slow exports. Request budget uses `--request-seconds`. HTTP 408/429/500/502/503/504 and transport errors get bounded retries. Valid `Retry-After` seconds or dates are respected; waits above ten seconds defer the run instead of retrying early. HTTP redirects, authentication/authorization failures, ID conflicts and validation failures stop without automatic retry or checkpoint advancement. Fix the underlying policy/source issue and retain original IDs; do not bypass it by changing identity or forging new timestamps. Server capacity/retention still determines acceptance; do not claim indefinite local delivery guarantees or rewrite an expired observation as fresh.

Exit codes: `0` local validation or confirmed delivery; `2` local configuration/input/state failure; `3` API refusal; `75` temporary/ambiguous delivery requiring a later resume; `130` operator interruption. Controlled diagnostics do not print raw response bodies, source fields, URLs containing credentials or bearer values. Do not enable third-party HTTP wire/debug logging around secrets.

## Cycle 15: negative tests and a real own-API lost-response replay

Verification uses mocked HTTP transports and this repository's own ASGI API only; no external service was contacted. `tests/unit/test_collector.py` covers byte-based splitting including multibyte evidence, stable IDs/digests, unsafe origins, duplicate/raw-credential input, Retry-After and stable retries, redirect/refusal behavior, token rotation, identity/target/input mismatch, exclusive locks, timeout, atomic persistence failure, safe CLI diagnostics, file alias protection, unbounded/compressed/malformed responses and incomplete receipts. `tests/unit/test_collector_api.py` runs a real own-API ingestion, loses the first response after commit, retries, then resumes: exactly one event, detection and open incident remain, with no automatic playbook execution.

```powershell
$env:PYTHONPATH = (Resolve-Path src).Path
.venv\Scripts\python.exe -m pytest tests/unit/test_collector.py tests/unit/test_collector_api.py -q
.venv\Scripts\python.exe -m ruff check src/art_sim/collector scripts/ingest_security_events.py tests/unit/test_collector.py tests/unit/test_collector_api.py
.venv\Scripts\python.exe -m mypy src/art_sim/collector scripts/ingest_security_events.py tests/unit/test_collector.py tests/unit/test_collector_api.py
```

Result on 2026-12-04: 43 targeted tests passed; Ruff and strict mypy passed. These checks establish local collector behavior and an own-API flow. A real deployment must still provision inventory, OIDC/service credentials, API persistence/backups and a customer-approved export source; no commercial connector, customer installation or external production validation is implied.
