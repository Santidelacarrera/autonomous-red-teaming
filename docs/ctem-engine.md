# CTEM engine: exposure analysis, threat intelligence and business impact

Phase-0 diagnosis, methodology and honest status of the CTEM modules (`art_sim.exposure`,
`art_sim.intel`, `art_sim.finops`). Everything here is **pure, offline and simulation-only**: the
engines read a modelled topology and feeds you already fetched; they never touch infrastructure.

## 1. Diagnosis (2026-11-07)

The repository already provided a hardened simulation platform (FastAPI + LangGraph + Neo4j, BAS
with a written-authorization gate, forced Postgres RLS, OIDC verified against Keycloak, remediation
with human approval, reporting). Its graph layer only offered a bounded BFS to a crown jewel. This
change adds the analytical core the product brief calls for, reusing the existing domain model
(`Asset`, `AssetRelationship`, `Vulnerability`, the relationship ease table of `RiskScorer`).

## 2. Exposure graph (`art_sim.exposure`)

* **Edge weight = ease index** in (0, 1], taken from the relationship type (same table as
  `RiskScorer`) and multiplied by `1.25` (capped at 1) only when the *target* has a vulnerability
  with **exploit evidence**. A bare CVE changes nothing. Traversal cost is `-ln(ease)`, so a
  path's cost is `-ln` of the product of eases. This is an **ordinal heuristic, not a probability
  of compromise**, and no output calls it one.
* **Algorithms and the question each answers**

| Algorithm | Applied to |
|---|---|
| BFS shortest path | fewest-hop route entry → crown jewel |
| Dijkstra (weighted) | most attainable route (max ease product) |
| Replacement-path "critical path" | per link: cost increase if removed; `None` = no alternative (single point of failure) |
| Brandes betweenness (weighted) | assets that sit between many pairs; reported *next to* the real reduction, never used alone |
| Degree / closeness | trust hubs and assets that reach much of the estate |
| Dinic max-flow / min-cut (node-split) | cheapest set of assets/relations disconnecting all entries from all targets; `feasible=False` when only a direct entry→target edge exists |
| Greedy modularity (Clauset–Newman–Moore) | blast-zone communities; trust edges crossing zones are flagged |

## 3. Choke Point ranking (`ChokePointEngine`)

Routes are enumerated (bounded: ≤16 hops, ≤50 000 routes; truncation is reported and makes every
reduction a *lower bound*). For route *r*: `mass(r) = ease_index(r) × target_value(r.target)`.
For candidate *c* (an asset or a trust/permission edge):

```
risk_reduction(c) = Σ mass(r) over routes through c  /  Σ mass(r) over all routes
residual_risk(c)  = 1 − risk_reduction(c)
```

A hub with high betweenness but no attack route ranks nowhere; a node whose routes have a bypass
shows a residual and the number of alternative routes still reaching the same targets.
Ranking order: reduction ↓, fully isolated targets ↓, known cost ↑ (unknown cost sorts *after*
known, never as free), asset before relationship, label. `simulate_mitigation` re-enumerates on an
isolated what-if graph and agrees with the ranked value (tested). A greedy weighted cover yields
a multi-step plan with cumulative reduction.

**Mitigation cost/time come only from a `MitigationCatalog` supplied by the operator.** Without
one they are `None` and reported as unknown.

## 4. Threat intelligence and prioritisation (`art_sim.intel`)

* `parse_kev` / `parse_epss_csv`: strict, bounded, offline parsers (no downloader in core; egress is
  the deployment's decision). A missing feed stays missing; staleness is exposed via `age_days`.
* **Finding status**: `DETECTED` (scanner match) · `CONFIRMED` (requires evidence refs) ·
  `INFERRED`. Only a `CONFIRMED` finding with exploit evidence raises the exploit factor.
  KEV means "exploited somewhere", not "exploitable here".
* **Score** (0–100, weights validated and configurable): exploitability is the weighted mean of the
  *available* factors (CVSS, EPSS, KEV, validated exploit); unavailable factors are dropped and
  listed, not assumed. `risk = exploitability × (w_impact·impact + w_path·attack_path)/100`.
  Each result carries a plain-language explanation of its drivers.
* **ATT&CK coverage** (`build_matrix`): a technique is covered only through recorded
  `Evaluation`s with an evidence reference; otherwise `NOT_EVALUATED`. Missed detections are `GAP`,
  contradictory outcomes `INCONSISTENT`.

## 5. FinOps (`art_sim.finops`)

* Cost kinds are never mixed: `MEASURED` (Kubecost window), `PROJECTED` (30-day extrapolation of a
  measured value, labelled), `ESTIMATED` (operator-supplied, source recorded).
* `attribute_costs` splits each allocation across the assets mapped to it; the attributed amounts
  sum **exactly** to the allocation (tested), so shared spend is never counted twice. Unmapped
  assets get *no data*, not zero.
* `assess_impact` renders the Spanish statement of the brief. Every unknown (cost, mitigation cost,
  time, potential loss) prints as *no disponible* and is listed under "Datos faltantes".
* The Kubecost parser targets the documented `/model/allocation` shape and is **verified against
  fixtures only** — it is not claimed operational until run against a live Kubecost.

## 6. Status against the product brief

| Capability | State |
|---|---|
| Graph algorithms, Choke Point engine, what-if, explainability | **Implemented and validated** (unit tests with hand-computed values) |
| KEV/EPSS parsing, finding status, prioritisation, ATT&CK coverage logic | **Implemented and validated** (fixtures) |
| Kubecost parsing, attribution, impact statement | **Implemented and validated against fixtures; live Kubecost not exercised** |
| NVD/CVE ingestion, MITRE STIX bundle import, feed downloader | Pending (parsers for KEV/EPSS only) |
| Asset discovery connectors (K8s API, cloud), incremental sync, change history | Pending — needs credentials/permissions; contracts exist in `adapters/` |
| Exposure REST endpoint (tenant-scoped, computed on demand from the Shadow scenario topology) | **Implemented and validated** (incl. cross-tenant 404) |
| Persisting results, endpoints for intel / FinOps / ATT&CK coverage | Pending |
| Choke Points panel in the Command Center | **Implemented and validated** (component tests, typecheck, lint, build) |
| CISO dashboard, interactive graph visualisation, FinOps panel | Pending |
| SOC 2 / ISO 27001 / NIST / CIS evidence mapping and PDF reports | Pending |
| Plans, licensing, metering, billing, subscriptions | Pending |
| Production readiness | **Unchanged: NOT READY** until `docs/go-live-checklist.md` is closed |
