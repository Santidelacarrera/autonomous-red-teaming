# Tenant inventory and remediation priorities

The platform analyses infrastructure it is **given**; it never connects to it. An organization hands
it a normalized export from its own scanners / CMDB (assets, the relationships between them, and
findings), and the platform ranks what to fix first. Everything is scoped to the organization in the
caller's verified token: the tenant is never taken from the request body.

## Endpoints

| Method and path | Permission | Purpose |
|---|---|---|
| `POST /api/v1/inventory/validate` | `inventory:write` | Advisory preview: validates schema, references against this tenant and prospective asset count without writes or metering; returns normalized UUIDs, counts and warnings. Commit the returned `normalized_bundle` to keep IDs stable. Concurrent changes and all limits are rechecked by import |
| `POST /api/v1/inventory/import` | `inventory:write` (operator, admin) | Merge a bundle (idempotent upsert). Answers `201` with a receipt, `422 INVENTORY_INTEGRITY` for a dangling reference, `402` when the plan's asset cap would be exceeded |
| `GET /api/v1/inventory` | `inventory:read` (viewer, operator, admin) | Counts, durability and threat-intelligence freshness |
| `GET /api/v1/inventory/priorities?limit=50` | `inventory:read` | Ranked findings, each with its factors and what is *not* known |
| `GET /api/v1/inventory/exposure` | `inventory:read` | Choke Points, minimum cut and single points of failure over **your own** topology (the same engine as the simulation view). Answers `available: false` with the reason (no relationships, no internet entry point, no crown jewel) instead of an empty analysis; with billing composed it needs the `choke_points` feature and is counted once per distinct inventory |
| `DELETE /api/v1/inventory/assets/{id}` | `inventory:write` | Remove an asset and, in cascade, its relationships and findings |

A bundle holds at most 100 assets, 200 relationships and 100 findings (the API body limit is 64 KB);
send large inventories as several bundles. An organization may hold up to 20,000 assets.

The console's **Priorities** page offers file/paste import to operators and administrators. It requires preview before an
explicit confirmation, and automatically refreshes priorities after a successful write. Viewer access remains read-only.
The fictional example is labelled as such. Development inventory is process-local and is lost on restart.

Priorities and exposure analyses share a per-instance capacity limit: at most two jobs and one per organization, admitted
before snapshots are loaded. A timed-out/disconnected caller does not release a thread that is still running. Overload
answers `503 ANALYSIS_BUSY`, `Retry-After: 2`; retry with backoff. Exposure timeout remains `available: false`; a priorities
timeout can produce a path-free fallback for at most 2,000 findings, otherwise it returns the retryable error. No unlimited
waiting queue is created. Deployments still need CPU/memory limits and shared rate limiting.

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

## Feeding the inventory from AWS and Kubernetes exports

The platform holds no cloud credentials and never connects to your accounts. You run the read-only
exports with your own tooling and `scripts/inventory_sync.py` converts the saved JSON and posts it:

```bash
aws ec2 describe-instances       > ec2.json        # Reservations -> instances, public IPs, security groups
aws ec2 describe-security-groups > sg.json         # ingress rules: 0.0.0.0/0 and group-to-group references
aws rds describe-db-instances    > rds.json
aws iam list-roles               > roles.json
aws s3api list-buckets           > s3.json
aws inspector2 list-findings     > inspector.json  # optional: CVE findings on EC2 instances
kubectl get nodes,pods,services,ingresses -A -o json > k8s.json

python scripts/inventory_sync.py --ec2 ec2.json --security-groups sg.json --rds rds.json \
    --iam-roles roles.json --s3 s3.json --inspector inspector.json --kubernetes k8s.json --dry-run
ART_API_TOKEN=... python scripts/inventory_sync.py --api https://art.example.com --ec2 ec2.json ...
```

What the converters emit, and only when the export proves it:

| Evidence in the export | Relationship |
|---|---|
| EC2/RDS instance with a public address **and** a security group open to `0.0.0.0/0` or `::/0` | `internet -> asset` (`NETWORK_REACHABLE`) |
| security group A admits members of group B (`UserIdGroupPairs`) | `B member -> A member` (`NETWORK_REACHABLE`) |
| instance profile with the same name as an exported role | `instance -> role` (`IAM_ASSUME_ROLE`) |
| pod `spec.nodeName` | `node -> pod` (`HOSTS`) |
| privileged container, `hostPID` / `hostNetwork` / `hostIPC`, or a `hostPath` volume | `pod -> node` (`CONTAINER_ESCAPE`) |
| Service label selector (same namespace) | `service -> pod` (`EXPOSES`) |
| Service of type `LoadBalancer` / `NodePort`, or an Ingress backend | `internet -> service` |
| `eks.amazonaws.com/role-arn` annotation | `pod -> role` (`IAM_ASSUME_ROLE`), the *same* asset as the AWS export's role |

Classification is yours, never guessed: tag an instance, database or role (or annotate a pod) with
`art:criticality=low|medium|high|critical` and `art:crown-jewel=true`. Untagged resources get the
documented default. (`aws iam list-roles` does not return tags; merge `get-role` output if you need
role tags.) Asset ids are UUIDv5 of the provider resource id, so **re-running with a fresh export updates
the same assets** instead of duplicating them. Anything that could not be resolved (an instance profile
with no matching role, an Ingress backend missing from the export, an Inspector finding for an unknown
instance) is printed as a warning and never invented. Inspector findings arrive as `detected`; only a
`confirmed` finding with validation evidence raises the exploit factor.

Verified against real AWS API response shapes (built with `moto` and read back through `boto3`, which
caught a real-world gap: security groups can live only on the network interface) and end to end through
the running API with the live KEV/EPSS feeds: Log4Shell (`CVE-2021-44228`, EPSS 1.000, KEV-listed) on an
instance on the internet-to-database route ranked first at risk 45.0, a 3.1-CVSS finding on the same asset at 5.0.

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
