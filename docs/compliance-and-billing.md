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
paths escaping the evidence root count as absent) and each attestation.

| Status | Meaning |
|---|---|
| `evidence_available` | every artifact exists, no test run failed, every operational requirement has a valid attestation |
| `partial_evidence` | some evidence exists but there are named gaps (missing file, failed test, test with no supplied execution result, missing/stale attestation) |
| `no_evidence` | nothing usable, **or** no platform capability evidences the control (e.g. encryption at rest, delegated to the operator's storage) |
| `out_of_platform_scope` | organizational controls (policies, people, incident-response plans) that software cannot evidence |

None of these means "compliant". Every report carries disclaimers saying so.

### Attestations and test results

* An **attestation** is `(requirement_id, attested_by, attested_at, reference)`. It does not count if
  it is future-dated, older than 365 days, or lacks an owner or reference.
* **Test evidence** proves a test *exists*. Pass `test_results={path: bool}` (e.g. from CI) to record
  that it ran; a failed result becomes a gap. A test artifact with **no supplied result** is also a gap
  (`<path>: test execution result not supplied`), so without CI results a control that relies on tests is at best
  `partial_evidence`, never `evidence_available`. The report says so (`test_results_supplied: false`,
  `test_evidence_without_execution_result: N`).
* **Evidence root.** Artifacts are read from `ART_COMPLIANCE_EVIDENCE_ROOT` (a directory laid out like the
  repository: `docs/`, `tests/`, ...). Unset, `art_sim.api.main` falls back to the source checkout only when it
  really is one (`pyproject.toml` present). In the runtime image (`docs/` and `tests/` are excluded, and the
  package lives in site-packages) nothing is found, so compliance reporting stays **unavailable**
  (`409 RESULT_NOT_AVAILABLE`, warning in the log) instead of listing every artifact as missing or pretending
  they exist. Mount or copy the evidence tree and set the variable to enable it.
* With default composition **no control that needs an operational fact is `evidence_available`**:
  that is intended.

### API

`GET /api/v1/compliance/report?framework=<soc2-tsc|iso27001-2022|nist-csf-2.0|cis-v8>&format=<json|markdown|pdf>`
— `compliance:read`, held **only by the `platform_admin` role**, and only when the caller's organization is the
configured platform organization (`ART_PLATFORM_ORGANIZATION_ID`; unset = nobody can read it, fail closed;
development defaults it to `default`). The report describes the platform (attestations, owners, references), not a
tenant, so a tenant administrator is refused (`403`, audited). A role claim inside any other organization is not
enough. `platform_admin` carries no tenant-administration capability and tenant runs stay mediated by organization.
A tenant-facing compliance report would need tenant-scoped evidence, which is **not built**. `409 RESULT_NOT_AVAILABLE` when no
evidence tree is available: the production composition wires `compliance_service_from_environment()`, which
returns nothing unless `ART_COMPLIANCE_EVIDENCE_ROOT` points at a directory holding the evidence artifacts (the runtime
image does not contain the repository's docs/tests to inspect). `format=json` (default) and `format=markdown` return the
report inline; `format=pdf` returns an `application/pdf` attachment (`control-evidence-report.pdf`), also available as
**Download PDF** on the console's Governance page. Any other format is `422`.
The same evidence qualifications apply to all formats; a PDF is not a certification.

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

### Unit-economics scenarios

`POST /api/v1/billing/unit-economics` requires `billing:read` (tenant administrator), applies the admin rate limit
and accepts a `UnitEconomicsScenario`. All monetary amounts and percentages are finite nonnegative **decimal strings**;
counts are strict integers. Required inputs include list price, infrastructure, runs and their cost, support time and rate,
payment fees, fixed operating cost and paying customers. Optional CAC/churn remain unknown when absent.
The computation is read-only: nothing is charged, persisted or fetched from another tenant or a payment provider.
It works independently of whether billing plans have been configured. The console exposes it under Governance.

The result explains contribution, operating break-even (customer count rounded up), a minimum list price for an editable
contribution-margin target, CAC payback, simplified contribution LTV and sensitivity to run volume. Negative contribution
has no reachable break-even; zero/missing churn has no finite LTV. Missing results are `null`, not zero. See
[commercial-readiness.md](commercial-readiness.md) for formulas, exclusions and the remaining validation work.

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
counter: `EntitlementService.report_assets()` is the only way to set it. The tenant inventory ([inventory.md](inventory.md))
calls it on every import and delete, and refuses an import that would exceed the plan's cap; until an organization has
imported anything the per-asset price reads **unknown ("not measured")**, never 0. Features are enforced
at the API: a plan without `choke_points` gets `402 FEATURE_NOT_IN_PLAN` on the exposure endpoint, which does not
consume quota. (The compliance report is no longer a plan feature: it is platform-level.)

### Production metering (durable ledger, operator-defined plans)

Set **both** `ART_BILLING_PLANS_PATH` and `ART_BILLING_SUBSCRIPTIONS_PATH` (neither, or startup is refused) to
two JSON files you write from your own commercial records. The Helm chart mounts them from a ConfigMap
(`billing.enabled`, `billing.existingConfigMap`); subscriptions are read at start-up, so roll the pods after a change.

```json
{"plans": [{"plan_id": "team", "name": "Team",
            "limits": {"simulation_run": 100, "exposure_analysis": null, "assets_monitored": 500},
            "features": ["choke_points"], "monthly_price": "499.00"}]}
```

```json
{"subscriptions": [{"organization_id": "acme", "plan_id": "team",
                    "period_anchor": "2026-11-01T00:00:00+00:00", "status": "active"}]}
```

Validation is strict and nothing is coerced: unknown keys, JSON numbers for money (prices are decimal strings),
negative or boolean limits, unknown metrics, naive timestamps, an anchor day above 28, a subscription that
names an unknown plan, duplicate ids, or a file over 1 MiB all stop the process at start-up.
The reader stops at 1 MiB plus one byte. Repeated JSON keys, nonstandard numeric
constants and excessively nested JSON are rejected. IDs, names, currency and anchor
dates must be actual nonempty strings; each asset tier must contain exactly
`up_to` and `unit_price`. Correct the operator files before restarting after an
upgrade; previously tolerated ambiguous configuration is now refused.

With the files present, usage goes to `PostgresUsageLedger` (migration `0005`, forced row-level security, the store
narrows its connection to one tenant per statement). Quota enforcement is **atomic across replicas**: the
check-and-record runs in one transaction under a per-(organization, metric) advisory lock, so two replicas can no
longer both read "9 of 10" and both record. `tests/integration/test_postgres_usage_ledger.py` fires 60 concurrent
consumers from two independent pools at a cap of 10 and requires exactly 10 to be recorded; a replayed event id is
answered as a duplicate (neither charged nor refused) even when the cap is exhausted, and usage survives a restart.
`GET /api/v1/billing/usage` then reports `ledger_durable: true`, and `/readiness` includes `billing_ledger`.

### What is NOT built (do not read this as done)

* **No payment provider** (Stripe etc.): nothing is charged, invoiced or sent anywhere. That needs
  real credentials and a decision by a person.
* **The development composition keeps an in-memory ledger** (`ledger_durable: false`): usage is lost on restart.
  Production no longer does (see below).
* Production composition leaves billing **off unless the operator supplies both files**; the development
  composition (`api/main.py`) wires an unlimited, unpriced `development` plan so local use is unaffected.
* No self-service plan changes, no admin API to manage subscriptions or attestations, no dunning, tax or
  proration.
