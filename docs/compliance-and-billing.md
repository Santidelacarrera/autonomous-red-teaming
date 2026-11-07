# Compliance evidence and SaaS metering

Two small engines, both honest about what they do **not** do. Neither claims certification,
neither calls an external service, neither invents a number.

## Compliance evidence (`art_sim.compliance`)

Maps platform capabilities to control identifiers of **SOC 2 (TSC), ISO/IEC 27001:2022 Annex A,
NIST CSF 2.0 and CIS Controls v8** (56 controls, 17 capabilities) and reports whether *evidence is
available*. Control identifiers are the frameworks' own; the titles are short paraphrases (the
standards' text is not reproduced, consult the official documents).

### How a status is decided

Every capability lists the artifacts that back it (design docs, tests, configuration/pipelines) and
the **operational requirements** only an operator can attest (production TLS edge, SIEM, backups
actually restored, a production IdP...). The engine checks each artifact on disk (existence + SHA-256;
paths escaping the repository root count as absent) and each attestation.

| Status | Meaning |
|---|---|
| `evidence_available` | every artifact exists, no test run failed, every operational requirement has a valid attestation |
| `partial_evidence` | some evidence exists but there are named gaps (missing file, failed test, missing/stale attestation) |
| `no_evidence` | nothing usable, **or** no platform capability evidences the control (e.g. encryption at rest, delegated to the operator's storage) |
| `out_of_platform_scope` | organizational controls (policies, people, incident-response plans) that software cannot evidence |

None of these means "compliant". Every report carries disclaimers saying so.

### Attestations and test results

* An **attestation** is `(requirement_id, attested_by, attested_at, reference)`. It does not count if
  it is future-dated, older than 365 days, or lacks an owner or reference.
* **Test evidence** proves a test *exists*. Pass `test_results={path: bool}` (e.g. from CI) to record
  that it ran; a failed result becomes a gap. Without results the report says so
  (`test_results_supplied: false`, `test_evidence_without_execution_result: N`).
* With default composition **no control that needs an operational fact is `evidence_available`**:
  that is intended.

### API

`GET /api/v1/compliance/report?framework=<soc2-tsc|iso27001-2022|nist-csf-2.0|cis-v8>&format=<json|markdown>`
— `compliance:read`, held **only by the `platform_admin` role**, and only when the caller's organization is the
configured platform organization (`ART_PLATFORM_ORGANIZATION_ID`; unset = nobody can read it, fail closed;
development defaults it to `default`). The report describes the platform (attestations, owners, references), not a
tenant, so a tenant administrator is refused (`403`, audited). A role claim inside any other organization is not
enough. `platform_admin` carries no tenant-administration capability and tenant runs stay mediated by organization.
A tenant-facing compliance report would need tenant-scoped evidence, which is **not built**. `409 RESULT_NOT_AVAILABLE` when not composed (production composition
leaves it off: the runtime image does not contain the repository's docs/tests to inspect).
Markdown only: **PDF output is not implemented** (print the Markdown/HTML from your own tooling).

## Plans, entitlements and metering (`art_sim.billing`)

* A **plan** is operator-defined: per-period hard caps per metric (`None` = unlimited, absent metric =
  not included), feature flags, and an optional `monthly_price`. **No prices ship with the code.** A
  plan without a price reports its charge as unknown, never as 0.
* A **subscription** ties an organization to a plan with a monthly billing anchor (day ≤ 28).
* **Metering** is an append-only, idempotent ledger: `event_id` is unique *per organization* (tenant B
  cannot collide with or replay tenant A's ids). Metrics: `simulation_run` (counted when a run is
  actually created; an idempotent replay is not charged) and `exposure_analysis` (counted once per run).
* **Fail closed:** no subscription, a suspended/unknown plan, a metric not in the plan or an exhausted
  quota → denied. Over quota the API answers `402 QUOTA_EXCEEDED` with a generic body; the exact reason
  is visible to admins at `GET /api/v1/billing/usage`.
* `GET /api/v1/billing/usage` (`billing:read`, admin) returns the caller's organization only: plan,
  period, used/limit/remaining per metric, features and a **non-binding invoice preview**.

Market price research to help the operator choose prices: [pricing-benchmark](pricing-benchmark.md).

### Hypothetical launch plans (`art_sim.billing.examples`)

Three plans derived from that research, **marked "hypothetical", never loaded by default and not referenced
by the production composition**. They exist as a template and as test fixtures; the operator must validate
them with real prospects and their own cost to serve.

| Plan | Price | Quotas (hypothesis) | Features |
|---|---|---|---|
| Starter | 299 USD / month; annual billing -20% (2,870.40 / year) | 20 runs, 20 analyses, 50 assets | none (no Choke points) |
| Team | 499 USD / month; annual billing -20% (4,790.40 / year) | 100 runs, 100 analyses, 250 assets | `choke_points` |
| Enterprise | per asset per year, volume tier: <=500 assets 30 USD, <=1,500 assets 25 USD, above 20 USD (every asset at the tier price); quote-based | unlimited | `choke_points`, `oidc_sso`, `audit_forwarding` |

Mechanics added for them: a `Subscription` can carry a **negotiated `discount_percent`** (early-access /
design-partner pricing, applied on top of the annual discount) and a billing interval; `compute_invoice_preview`
returns the amount **and the arithmetic behind it** (`basis`). The **`assets_monitored` gauge** is a cap, not a
counter: `EntitlementService.report_assets()` is the only way to set it and nothing in the platform calls it yet
(no discovery connectors), so a per-asset price reads **unknown ("not measured")**, never 0. Features are enforced
at the API: a plan without `choke_points` gets `402 FEATURE_NOT_IN_PLAN` on the exposure endpoint, which does not
consume quota. (The compliance report is no longer a plan feature: it is platform-level.)

### What is NOT built (do not read this as done)

* **No payment provider** (Stripe etc.): nothing is charged, invoiced or sent anywhere. That needs
  real credentials and a decision by a person.
* **The ledger and subscription registry are in-memory** (`ledger_durable: false` in the response):
  usage is lost on restart and not shared across replicas. A production deployment needs a transactional
  store (PostgreSQL) behind the `UsageLedger` protocol; the quota check and the record are separate
  steps, so concurrent requests can overshoot a cap by the number of in-flight requests.
* Production composition (`api/production.py`) leaves billing unconfigured on purpose; the development
  composition (`api/main.py`) wires an unlimited, unpriced `development` plan so local use is unaffected.
* No self-service plan changes, no admin API to manage subscriptions or attestations, no dunning, tax or
  proration.
