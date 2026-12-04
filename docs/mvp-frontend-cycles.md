# MVP review: frontend cycles 6–10

Reviewed 2026-12-04. Scope: existing authenticated dashboard, existing inventory and operations API contracts. These changes do not establish production readiness, external connector delivery, security certification, competitive superiority, revenue or profitability.

## Cycle 6 — First usable investigation

Finding: an empty organization received empty totals and implementation-oriented inventory guidance without a clear path into operations.

Implemented: operations now shows a three-step first-use checklist when inventory or observations are missing, links to inventory, explains role-dependent source submission and later verification, and identifies missing observations as a data gap. The inventory empty state explains preview/confirmation and distinguishes fictional development data. An inventory import receipt links directly to operations; imported inventory without findings links to observation intake without claiming security.

Validation: existing priorities/import tests remain passing; new empty-viewer test checks the inventory link, guidance and absence of administrator intake controls.

## Cycle 7 — Structured, deliberate observation intake

Finding: submitting observations required hand-written JSON and manually maintaining the backend's mutually exclusive target fields.

Implemented: a guided intake form covers configuration, authentication, inventory vulnerability and post-change verification. Category-specific controls generate only relevant fields. Local validation checks complete UUIDs, source/subject syntax, explicit ISO timezone and valid calendar dates, the seven-day/five-minute time window, evidence reference limits and request bytes. An explicit inventory lookup uses the existing bounded graph endpoint and honestly reports empty/truncated results. Preparation generates one stable event UUID and an exact reviewable payload. Submission requires a separate confirmation; failures preserve the payload/UUID for retry, and success prevents repeated submission until starting another observation. Advanced JSON remains available and never submits automatically.

Validation: tests check preview without writes, exact payload reuse on retry, success locking, invalidated previews after edits, conditional fields, explicit inventory lookup, malformed JSON, UUID/source/subject/reference/date boundaries and payload field isolation. The server remains authoritative for membership, quotas, evidence provenance and replay enforcement.

## Cycle 8 — Evidence and governed investigation

Finding: the inspector omitted source references and target qualifiers, required copying verification UUIDs by hand, and retained old evidence after a successful update/playbook.

Implemented: source evidence includes linked references, control/reported state, subject or inventory finding, event IDs and content digests. Eligible retained verification can be selected explicitly without submitting a resolution. Resolution requires a complete UUID and loaded evidence. After every successful update/playbook, latest evidence is fetched before the parent summary refresh so requests respect tenant admission. If that fetch fails, the successful update stays visible and further decisions are disabled until reopening. CAS conflicts reload the incident and evidence without retrying the mutation; failed conflict reloads block stale decisions with distinct wording.

Validation: new tests cover reference rendering, deliberate retained verification selection/resolution, successful-update evidence reload failure, failed conflict reload and disabled actions. Existing tests cover viewer controls, expected-version submission, conflict non-retry, MFA reauthentication and investigation visibility during summary refresh.

## Cycle 9 — Session, race and accessible interaction review

Finding: inventory import callbacks could outlive API credential replacement; in-flight incident mutations could refresh a page after its investigation was closed; private component state had no explicit credential/tenant remount boundary.

Implemented: generation checks suppress stale observation, inventory and investigation completions. Busy state is owned by the initiating API instance so a replacement credential context is not stuck waiting on an old request. Investigation mutations have a synchronous duplicate-action lock. The verified Identity type includes the backend's optional organization identifier for compatibility with existing callers. The private command center remounts using a non-secret numeric credential generation and verified issuer/organization/subject. Replacing credentials deliberately clears unsaved form state, including token refresh, instead of carrying private drafts into a potentially changed tenant or permission context. New fields have associated labels; validation uses alert semantics, receipts use status semantics, and previews/evidence use named regions/lists with native controls.

Validation: regression tests resolve an old observation submission and an old inventory validation after API replacement and confirm that no stale callback/preview is accepted and the replacement context remains usable. Existing role/session/race tests remain passing. No browser automation, screen-reader audit or manual responsive-browser pass was performed in this cycle; automated DOM assertions are not a complete accessibility audit.

## Cycle 10 — Verification and limits

Integration follow-up: the operations summary now reports retained evidence in MiB and archived replay ID usage against the server-provided limits. A warning appears at 80% of either limit; archival stays a separate authorized operator maintenance task, and replay IDs remain protected. Older deployments without the optional storage summary show usage as unavailable instead of invented zeros. Tests cover both thresholds and the older response shape; no maintenance controls or new requests were added.

Final checks after the calendar-date, failed-conflict-reload and storage summary changes:

- `cd frontend; npm test`: **206 tests passed across 34 files** (baseline 178 tests).
- `cd frontend; npm run build`: passed TypeScript project build and Vite production bundling; JavaScript approximately 342.35 kB / 102.55 kB gzip.
- `cd frontend; npm run lint`: passed with zero warnings allowed.
- `git diff --check`: passed; unrelated Python files emitted line-ending notices only.

No dependency or lockfile changes were required. These frontend changes call existing endpoints and make no live infrastructure changes. Automated tests use mocked HTTP/component boundaries; they do not validate an actual production collector, identity provider, browser deployment, customer onboarding or commercial conversion. Inventory vulnerability intake still requires the inventory finding UUID; the graph endpoint does not expose full finding records for a finding picker. Verification eligibility and successful incident resolution remain backend decisions tied to the original authenticated collector/source. Production operation still requires configured durable services, authorized inventory/collectors, an identity provider, operational ownership and the broader release checks tracked by the main review.
