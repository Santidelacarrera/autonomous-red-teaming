# MITRE ATT&CK catalog (versioned, verified)

`art_sim.intel.attack_catalog` keeps a **compact, versioned copy of the official ATT&CK Enterprise catalog** and
resolves operator-asserted technique ids against it. It never attributes a technique on its own.

## Source and provenance
- Source: the official STIX 2.1 bundle in `mitre-attack/attack-stix-data`
  (`https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json`).
- `scripts/fetch_attack_catalog.py` (monthly is plenty; ATT&CK ships a few releases a year) downloads over HTTPS from the
  allow-listed host only (manual redirects, 128 MiB cap), parses with the strict parser and **atomically** publishes
  `attack-catalog.json` into `ART_INTEL_DIR`. An invalid download keeps the previous good file.
- The published file records the catalog **version**, the **SHA-256 of the exact upstream bytes**, the source URL and the build
  time. `GET /api/v1/attack/catalog` returns them (`available: false` when nothing is loaded, never a guessed version).
- Verified against the real bundle on 2026-11-26: ATT&CK v20.1, 867 `attack-pattern` objects, 149 revoked (dropped), 718 active
  (480 sub-techniques, 12 deprecated but kept and flagged), 0.5 MB normalized, ~0.6 s to parse.

## What the platform does with it
- `GET /api/v1/attack/techniques/{T####[.###]}`: name, tactics, platforms, a 500-char description and the official URL.
- Mesh cycle report: each rule's **operator-asserted** mapping (`MeshService(attack_map=...)`; the lab fixture ships an
  illustrative one) is resolved against the loaded catalog. Ids the catalog lacks are listed as `unresolved`; with no catalog
  they are listed as `unverified`. The PDF says so.

## Limits
- Enterprise domain only (no Mobile/ICS). Relationships between techniques, mitigations and groups are not imported.
- No scheduled job ships for this fetch (the KEV/EPSS CronJob is separate): run the script from cron/CronJob/compose.
- The rule-to-technique mapping is operator knowledge; the platform checks that the ids exist, not that the mapping is right.
