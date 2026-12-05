# Inventory finding selection in the MVP console

The guided telemetry form previously required an operator to copy a vulnerability UUID
without seeing its inventory context. It now offers an explicit, asset-scoped lookup for
both a vulnerability observation and a vulnerability verification observation.

1. Choose an inventoried asset or enter its UUID.
2. Choose the inventory vulnerability category, or the inventory-finding verification target.
3. Optionally enter a title, CVE or finding UUID search, then select **Load findings for
   this asset**. The console does not start inventory queries automatically while typing.
4. Choose a finding and review its reported severity, inventory status and source evidence
   references. Results are paginated in groups of at most 50; the total and current range
   are visible. An empty result is not presented as proof of an unaffected asset.
5. Enter the source observation's own alias, time and evidence references, prepare the
   stable-ID preview, review it and submit explicitly.

The lookup uses `GET /api/v1/inventory/findings` with the selected `asset_id`, a literal
`query` and bounded `limit`/`offset`. It sends no organization identifier; the backend
derives the tenant from the verified credential. The console checks the returned finding
and vulnerability IDs agree and belong to the selected asset before making them selectable.
The backend remains authoritative for identity, membership, quotas and source verification.

Changing the asset, observation category or verification target clears the finding choice.
Changing the search also clears the selected ID and preview. Late lookup responses are
ignored after a replacement search, asset change or credential-context replacement. Replacing
the API credential context remounts the whole private intake draft and does not carry source
fields, selected references or prepared payloads into the new context. A failed submission
within the same context retains its existing stable event ID for an explicit retry.

Imported finding evidence is shown as context, never silently copied into a telemetry
observation. Inventory status such as `detected`, `inferred` or `confirmed` remains a source
claim and does not prove compromise. Verification must still satisfy the incident's original
authenticated collector/source and post-change evidence requirements.

**Enter a finding UUID manually** remains a deliberate disclosure for operators with a
known record. The server still checks the same asset/tenant relationship. The advanced JSON
batch workflow remains available without automatic submission.

Automated validation covers encoded literal queries, explicit lookup, exact selected-ID
previews without copied evidence, pagination, context invalidation, old/new request races,
foreign-asset responses, empty inventories and the manual fallback. The completed frontend
run passed **215 tests across 36 files**, including nine new picker/request regressions;
lint, TypeScript typecheck and production build also passed. The production JavaScript bundle
was approximately 347.64 kB / 103.94 kB gzip. Browser acceptance has its own evidence and does
not turn these component tests into an independent accessibility audit.
