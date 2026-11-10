# Tenant inventory and remediation priorities

The platform analyses infrastructure it is **given**; it never connects to it. An organization hands
it a normalized export from its own scanners / CMDB (assets, the relationships between them, and
findings), and the platform ranks what to fix first. Everything is scoped to the organization in the
caller's verified token: the tenant is never taken from the request body.

## Endpoints

| Method and path | Permission | Purpose |
|---|---|---|
| `POST /api/v1/inventory/import` | `inventory:write` (operator, admin) | Merge a bundle (idempotent upsert). Answers `201` with a receipt, `422 INVENTORY_INTEGRITY` for a dangling reference, `402` when the plan's asset cap would be exceeded |
| `GET /api/v1/inventory` | `inventory:read` (all roles) | Counts, durability and threat-intelligence freshness |
| `GET /api/v1/inventory/priorities?limit=50` | `inventory:read` | Ranked findings, each with its factors and what is *not* known |
| `DELETE /api/v1/inventory/assets/{id}` | `inventory:write` | Remove an asset and, in cascade, its relationships and findings |

A bundle holds at most 100 assets, 200 relationships and 100 findings (the API body limit is 64 KB);
send large inventories as several bundles. An organization may hold up to 20,000 assets.

```bash
curl -sS -X POST "$API/api/v1/inventory/import" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{
  "assets": [
    {"asset_id": "6b0f6a1e-0000-4000-8000-000000000001", "name": "internet", "asset_type": "internet", "environment": "production", "provider": "aws"},
    {"asset_id": "6b0f6a1e-0000-4000-8000-000000000002", "name": "payments-api", "asset_type": "compute", "environment": "production", "provider": "aws", "criticality": "high"},
    {"asset_id": "6b0f6a1e-0000-4000-8000-000000000003", "name": "customer-db", "asset_type": "database", "environment": "production", "provider": "aws", "criticality": "critical", "is_crown_jewel": true}
  ],
  "relationships": [
    {"source_asset_id": "6b0f6a1e-0000-4000-8000-000000000001", "target_asset_id": "6b0f6a1e-0000-4000-8000-000000000002", "relationship_type": "NETWORK_REACHABLE"},
    {"source_asset_id": "6b0f6a1e-0000-4000-8000-000000000002", "target_asset_id": "6b0f6a1e-0000-4000-8000-000000000003", "relationship_type": "ACCESS"}
  ],
  "findings": [
    {"vulnerability": {"cve_id": "CVE-2021-44228", "title": "Log4Shell", "severity": "critical", "cvss_score": 10.0,
                       "affected_asset_id": "6b0f6a1e-0000-4000-8000-000000000002"}}
  ]
}'
```

## How a finding is ranked

`risk = exploitability × (0.5 × business_impact + 0.5 × attack_path) / 100`, all on a 0–100 scale
(weights are operator-tunable; see `art_sim.intel.prioritization`).

* **exploitability** blends CVSS, EPSS, CISA KEV membership and validated exploit evidence. A factor
  with no data is *dropped and listed in `missing_factors`*; it is never assumed to be 0 or 1. KEV
  means exploited somewhere in the wild, not confirmed here: only a `confirmed` finding (one that
  cites validation evidence such as a BAS run) raises the "exploit" factor.
* **business_impact** comes from the asset's criticality and crown-jewel flag.
* **attack_path** is the share of attack-route mass that passes through the asset, computed on the
  organization's own graph (entry points are `internet` assets, targets are crown jewels). Without
  relationships or an internet entry point the response says the factor is *unavailable*.
* **remediation_priority** divides by mitigation cost only when that cost is known; otherwise
  `mitigation_cost` is listed as unknown and the ranking stays on risk.

## Threat-intelligence feeds

`scripts/fetch_intel_feeds.py` downloads the CISA KEV catalogue and the FIRST EPSS scores (the only
outbound traffic the platform makes, HTTPS to `www.cisa.gov` and `epss.empiricalsecurity.com`, with
redirects restricted to that allow-list). Each file is validated by the same strict parsers the API
uses and atomically replaces the previous one, so a malformed or hostile download never reaches the
API. Run it on a schedule: the compose stack has an `intel-fetch` service (every 6 h) and the Helm
chart an `intel` CronJob (`intel.enabled`, needs a ReadWriteMany claim). The API reads the files
named by `ART_INTEL_KEV_PATH` / `ART_INTEL_EPSS_PATH`, reloads them when they change, keeps the last
good data if a new file is rejected, and reports the feed age and any error in `GET /api/v1/inventory`.
Without feeds the API still ranks by CVSS, impact and exposure and states that EPSS/KEV were excluded.

Verified against the **live** feeds on 2026-11-10: 1,779 KEV entries and 402,773 EPSS scores parsed
in about 2 s, and the script's allow-list, size bound and atomic publication are covered by
`tests/unit/test_intel_fetch.py`.

## Storage and isolation

* Development: in-memory (not durable). Production: `PostgresInventoryStore` over migration `0004`.
* Rows are keyed by `(organization_id, …)`, so two tenants can hold the same asset UUID without
  touching each other, and relationships/findings reference their assets through **composite foreign
  keys** (a tenant cannot link to, or attach a finding to, an asset it does not hold; deletes cascade
  inside the organization).
* Row-level security is forced on all three tables and the store narrows its own connection to the
  `tenant` scope for exactly one organization before every statement, so even the trusted coordinator
  pool cannot read or write another tenant's rows while handling inventory
  (`tests/integration/test_postgres_inventory.py`, run as an unprivileged role).
* `/readiness` reports `inventory: ok` only when the pool carries the coordinator scope and the
  schema exists.
* Entitlements: when billing is composed, an import that would push the organization past its plan's
  `assets_monitored` cap is refused, and the gauge in `GET /api/v1/billing/usage` is now measured
  instead of unknown.
