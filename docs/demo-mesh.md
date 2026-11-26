# Demo: Detect, Understand, Remediate, Verify (synthetic lab)

Everything here runs against a **synthetic lab fixture** (`art_sim.mesh.lab`): three invented settings on one
in-memory asset. It never touches real infrastructure. The development composition wires it automatically.

## Run
```bash
docker compose up --build        # or: python -m uvicorn art_sim.api.main:app
```
Dev tokens: `Authorization: Bearer development:<role>:<subject>[#<organization>]`.

```bash
A='Authorization: Bearer development:operator:alice#acme'
V='Authorization: Bearer development:viewer:vera#acme'

# 1. Detect + understand + remediate what policy allows on its own
curl -s -X POST localhost:8000/api/v1/mesh/scan -H "$A" -H 'Content-Type: application/json' -d '{"asset_id":"lab-1"}'
```
Expected: three incidents.
| Rule | Outcome | Why |
|---|---|---|
| `LAB-PUBLIC` | `VERIFIED` | validated in a sandbox copy, LOW risk, reversible, allow-listed: applied automatically, then observed on the live state |
| `LAB-TLS` | `AWAITING_APPROVAL` | MEDIUM change risk: nothing applied until a person approves *that exact patch hash* |
| `LAB-MFA` | `BLOCKED` | change risk undetermined: never runs |

```bash
# 2. Approve exactly what you reviewed (the approver is taken from your token, not from the body)
curl -s -X POST localhost:8000/api/v1/mesh/incidents/<LAB-TLS id>/approve -H "$A" \
     -H 'Content-Type: application/json' -d '{"artifact_sha256":"<patch sha256 from the incident>"}'

# 3. Verify later: observation checks close the incident after the window (30 min by default)
curl -s -X POST localhost:8000/api/v1/mesh/incidents/<id>/monitor -H "$A"

# 4. Evidence: tamper-evident audit chain and the cycle report
curl -s localhost:8000/api/v1/mesh/audit -H "$V"
curl -s 'localhost:8000/api/v1/mesh/report?format=pdf' -H "$V" -o mesh-cycle-report.pdf
```
The console (**Mesh defense**) shows the same flow: facts vs. inference, proposed change, validation checks, history,
approve/reject/close buttons, and the report download.

## What to look for
- A wrong hash in step 2 answers `409 APPROVAL_NOT_ACCEPTED` and changes nothing.
- A second scan opens nothing (deduplication) and re-executes nothing.
- Another tenant's token sees no incidents, no audit and a `404` for your ids.
- The report counts *recommended*, *human-approved*, *executed*, *rolled back* and *verified* separately and prints
  its data source (`lab-fixture`) and limitations.
