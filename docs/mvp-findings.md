# Finding discovery for the MVP pilot

An operator can select an inventory finding for an observation without copying its UUID
from an export. The authenticated read endpoint is:

```text
GET /api/v1/inventory/findings?asset_id=<uuid>&query=<literal>&limit=50&offset=0
```

It requires `inventory:read` and scopes every query to the verified organization. No query
parameter changes that organization. An unknown asset UUID or another tenant's UUID returns
an empty result. A collector-only credential cannot browse the inventory; the operator's
read credential and the source collector's ingest credential retain different capabilities.

| Parameter | Contract |
| --- | --- |
| `asset_id` | Optional UUID. Restricts results to one inventoried asset. |
| `query` | Optional literal substring of title, CVE or finding UUID, case-insensitive. Leading/trailing whitespace is trimmed. At most 128 characters; control characters are rejected. `%`, `_` and quotes are ordinary characters, not SQL wildcards or expressions. |
| `limit` | Integer 1–100; default 50. |
| `offset` | Integer 0–200000; default 0. |

The response contains `items`, `total`, `limit` and `offset`. Each item includes the complete
normalized `vulnerability`, its evidence `status` and `evidence_refs`, plus an explicit
`finding_id`. The finding ID equals `vulnerability.vulnerability_id` and is the UUID accepted
by the telemetry event's `vulnerability_id` field. Selecting a finding does not submit an
observation or promote imported evidence to a confirmed compromise.

Results have a stable ascending UUID order. The total counts the same asset/query filters
as the page. An offset beyond the final row returns an empty page with the matching total.
Pages requested at different times can reflect intervening imports; clients should restart
pagination after changing the asset or query rather than combine unrelated result sets.

## Storage and intake behavior

Both the development memory store and PostgreSQL implement bounded page and ID lookups.
PostgreSQL uses one statement for rows and total, so both see one MVCC snapshot even when
the inventory adapter borrows a caller's read-committed transaction. The query never loads
or validates the whole tenant inventory in Python. The existing tenant/asset index serves
asset-scoped filtering; no new migration or database extension is needed.

Vulnerability observation intake resolves only the submitted finding UUIDs (at most 100 in
one intake batch). It retains the existing checks that every asset belongs to the tenant
and that each referenced finding affects that asset. Missing or misbound references refuse
the batch without partial writes. Critical severity remains based on the retained inventory
finding, not a severity claim supplied by a collector. An archived, unchanged event replay
retains its existing duplicate behavior rather than needing the finding to be reloaded.

## Verification scope

The focused local suite passes **26 new unit/API cases** and **51 cases including existing
inventory and detection regressions**. It covers tenant binding, literal search, pagination,
UUID/evidence round trips, argument bounds, detached copies, role permissions and intake
with whole-inventory snapshot access forbidden.

Six PostgreSQL cases additionally exercise actual RLS, identical IDs in adjacent tenants,
single-connection borrowed transactions, concurrent commits during standalone/borrowed
page reads and refusal of corrupted record bindings. They require a real disposable test
database and are not counted as passing when PostgreSQL is unavailable locally. The final
release evidence must identify the CI revision on which they actually execute.

Ruff and strict mypy pass for the changed backend and focused tests. No live cloud discovery,
scanner invocation or infrastructure remediation is introduced by this endpoint.
