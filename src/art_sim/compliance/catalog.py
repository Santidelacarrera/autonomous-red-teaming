"""Capability and control catalog.

Control identifiers are those published by each framework; titles are short paraphrases in our
own words (the standards' text is not reproduced; consult the official documents). A control is
mapped to a capability only when the capability's evidence is genuinely relevant to it. Controls
the platform cannot evidence stay unmapped on purpose so the report shows an honest gap.
"""

from __future__ import annotations

from art_sim.compliance.models import (
    Artifact,
    Capability,
    ControlMapping,
    EvidenceKind,
    Framework,
    OperationalRequirement,
)

_D, _T, _C = EvidenceKind.DESIGN, EvidenceKind.TEST, EvidenceKind.CONFIGURATION

CAPABILITIES: tuple[Capability, ...] = (
    Capability(
        "human-approval-gate",
        "High-impact actions require a valid human approval",
        (
            Artifact(_D, "docs/security-controls.md", "Mechanism and negative cases"),
            Artifact(_T, "tests/security/test_approval_controls.py", "Approval, expiry, replay, proof forgery"),
        ),
    ),
    Capability(
        "tenant-isolation",
        "Application-level isolation between organizations",
        (
            Artifact(_D, "docs/authorization.md", "Tenant mediation design"),
            Artifact(_T, "tests/security/test_org_isolation.py", "Cross-tenant access refused on every route"),
        ),
    ),
    Capability(
        "row-level-security",
        "Database-enforced tenant isolation (PostgreSQL RLS)",
        (
            Artifact(_C, "migrations/versions/0003_row_level_security.py", "RLS policies"),
            Artifact(_C, "deploy/postgres/app-role.sql", "Unprivileged application role"),
            Artifact(_T, "tests/integration/test_row_level_security.py", "RLS against a real PostgreSQL"),
        ),
        (
            OperationalRequirement(
                "managed-postgres-app-role",
                "Production uses the unprivileged application role (no superuser / BYPASSRLS)",
            ),
        ),
    ),
    Capability(
        "role-based-access",
        "Central role-to-permission policy with fail-closed authorization",
        (
            Artifact(_C, "src/art_sim/security/permissions.py", "Single permission policy"),
            Artifact(_D, "docs/authorization.md", "Roles and permissions"),
            Artifact(_T, "tests/security/test_identity_security.py", "Role matrix and denial paths"),
        ),
    ),
    Capability(
        "oidc-authentication",
        "OIDC authentication with verified tokens and MFA step-up",
        (
            Artifact(_D, "docs/authentication.md", "Authentication design"),
            Artifact(_T, "tests/integration/test_oidc_keycloak.py", "Real IdP (Keycloak) token verification"),
            Artifact(_T, "tests/security/test_identity_hardening.py", "Token and claim hardening"),
        ),
        (
            OperationalRequirement(
                "production-idp",
                "A production OIDC tenant issues tokens with audience, roles and org_id claims",
            ),
        ),
    ),
    Capability(
        "tamper-evident-audit",
        "Hash-chained, verifiable audit trail",
        (
            Artifact(_C, "src/art_sim/security/audit_chain.py", "Hash chain implementation"),
            Artifact(_C, "scripts/verify_audit_log.py", "Independent verifier"),
            Artifact(_T, "tests/security/test_audit_integrity.py", "Tampering, loss and duplication detected"),
        ),
        (
            OperationalRequirement(
                "siem-forwarding", "Audit events are forwarded to the operator's SIEM with retention"
            ),
        ),
    ),
    Capability(
        "input-sanitization-redaction",
        "Input sanitization and secret redaction",
        (
            Artifact(_T, "tests/security/test_sanitizer_adversarial.py", "Adversarial sanitizer inputs"),
            Artifact(_T, "tests/security/test_redaction_adversarial.py", "Adversarial redaction inputs"),
            Artifact(_T, "tests/security/test_fuzz_security.py", "Fuzzed security boundaries"),
        ),
    ),
    Capability(
        "backup-and-recovery",
        "Backup and restore with a recovery drill",
        (
            Artifact(_D, "docs/disaster-recovery.md", "Recovery procedure"),
            Artifact(_C, "scripts/backup_restore_drill.sh", "Backup, restore and RLS-survival check"),
            Artifact(_C, ".github/workflows/dr-drill.yml", "Scheduled recovery drill"),
        ),
        (
            OperationalRequirement(
                "managed-database-backups", "Production database backups exist, are monitored and were restored"
            ),
        ),
    ),
    Capability(
        "data-retention",
        "Bounded retention and deletion of operational data",
        (
            Artifact(_D, "docs/data-retention.md", "Retention policy mechanism"),
            Artifact(_C, "src/art_sim/retention/job.py", "Retention job"),
            Artifact(_T, "tests/integration/test_postgres_retention.py", "Retention against PostgreSQL"),
        ),
    ),
    Capability(
        "supply-chain-integrity",
        "Pinned dependencies, provenance and image attestation",
        (
            Artifact(_D, "docs/supply-chain.md", "Supply-chain controls"),
            Artifact(_C, "requirements.lock", "Locked dependencies"),
            Artifact(_C, ".github/workflows/ci.yml", "CI: scan, attest, verify provenance"),
            Artifact(_C, ".github/workflows/scorecard.yml", "OpenSSF Scorecard"),
        ),
    ),
    Capability(
        "vulnerability-detection",
        "Automated vulnerability and secret scanning",
        (
            Artifact(_C, ".github/workflows/ci.yml", "Dependency, image and secret scans"),
            Artifact(_C, ".github/workflows/codeql.yml", "Static analysis"),
        ),
        (
            OperationalRequirement(
                "vulnerability-triage", "Findings are triaged within a defined timeframe by a named owner"
            ),
        ),
    ),
    Capability(
        "secure-development",
        "Typed, linted, security-tested development pipeline",
        (
            Artifact(_C, "pyproject.toml", "mypy strict, ruff and bandit configuration"),
            Artifact(_D, "docs/threat-model.md", "Threat model"),
            Artifact(_T, "tests/security/test_cypher_validator_adversarial.py", "Injection-resistant query validation"),
        ),
    ),
    Capability(
        "change-management",
        "Reviewed, pipeline-gated changes",
        (
            Artifact(_D, "CONTRIBUTING.md", "Contribution and review process"),
            Artifact(_C, ".github/workflows/ci.yml", "Required checks"),
        ),
        (
            OperationalRequirement(
                "branch-protection", "Branch protection requires review and passing checks on the default branch"
            ),
        ),
    ),
    Capability(
        "transport-security",
        "TLS at the edge and between components",
        (
            Artifact(_D, "docs/tls-edge.md", "Edge TLS design"),
            Artifact(_C, "deploy/edge", "Edge configuration"),
        ),
        (
            OperationalRequirement(
                "edge-tls", "Production traffic terminates TLS 1.2+ at an operator-managed edge/WAF"
            ),
        ),
    ),
    Capability(
        "secret-management",
        "Secrets supplied by a secret manager, never in source",
        (
            Artifact(_C, "deploy/secrets", "Secret provider wiring"),
            Artifact(_T, "tests/integration/test_mounted_secret_provider.py", "Mounted secret provider"),
        ),
        (OperationalRequirement("secret-manager", "Production secrets live in the operator's secret manager"),),
    ),
    Capability(
        "monitoring-telemetry",
        "Metrics and traces exported through OpenTelemetry",
        (
            Artifact(_C, "src/art_sim/observability/telemetry.py", "Telemetry implementation"),
            Artifact(_C, "deploy/otel-collector.yaml", "Collector configuration"),
            Artifact(_T, "tests/integration/test_otlp_wire.py", "OTLP wire format"),
        ),
        (
            OperationalRequirement(
                "metrics-and-alerting", "A metrics backend receives telemetry and alerts reach an on-call owner"
            ),
        ),
    ),
    Capability(
        "exposure-risk-analysis",
        "Evidence-based exposure analysis and prioritisation",
        (
            Artifact(_D, "docs/ctem-engine.md", "Methodology and honest limits"),
            Artifact(_T, "tests/unit/test_exposure.py", "Graph algorithms and Choke Points"),
            Artifact(_T, "tests/unit/test_intel.py", "Prioritisation with explicit unknowns"),
        ),
    ),
)

_S, _I, _N, _X = Framework.SOC2, Framework.ISO27001, Framework.NIST_CSF, Framework.CIS

CONTROLS: tuple[ControlMapping, ...] = (
    # SOC 2 Trust Services Criteria
    ControlMapping(_S, "CC1.1", "Commitment to integrity and ethics", organizational=True,
                   note="Organizational; evidenced by policies and HR records, not by software."),
    ControlMapping(_S, "CC3.2", "Risk identification and analysis", ("exposure-risk-analysis",)),
    ControlMapping(_S, "CC6.1", "Logical access security",
                   ("role-based-access", "oidc-authentication", "tenant-isolation", "row-level-security")),
    ControlMapping(_S, "CC6.2", "Access provisioning and registration", ("oidc-authentication",)),
    ControlMapping(_S, "CC6.3", "Role-based, least-privilege access", ("role-based-access",)),
    ControlMapping(_S, "CC6.6", "Boundary protection", ("transport-security",)),
    ControlMapping(_S, "CC6.7", "Protection of data in transmission", ("transport-security",)),
    ControlMapping(_S, "CC7.1", "Detection of vulnerabilities", ("vulnerability-detection", "supply-chain-integrity")),
    ControlMapping(_S, "CC7.2", "Monitoring for anomalies", ("monitoring-telemetry", "tamper-evident-audit")),
    ControlMapping(_S, "CC7.3", "Evaluation of security events", ("tamper-evident-audit",)),
    ControlMapping(_S, "CC7.4", "Incident response", organizational=True,
                   note="Needs an incident-response plan and exercises; the platform only supplies the audit trail."),
    ControlMapping(_S, "CC8.1", "Change management",
                   ("change-management", "secure-development", "human-approval-gate")),
    ControlMapping(_S, "A1.2", "Backup and recovery infrastructure", ("backup-and-recovery",)),
    ControlMapping(_S, "A1.3", "Recovery plan testing", ("backup-and-recovery",)),
    ControlMapping(_S, "C1.2", "Disposal of confidential information", ("data-retention",)),
    # ISO/IEC 27001:2022 Annex A
    ControlMapping(_I, "A.5.1", "Policies for information security", organizational=True,
                   note="Organizational policy set; not evidenced by software."),
    ControlMapping(_I, "A.5.15", "Access control", ("role-based-access", "tenant-isolation")),
    ControlMapping(_I, "A.5.17", "Authentication information", ("secret-management", "oidc-authentication")),
    ControlMapping(_I, "A.5.18", "Access rights", ("role-based-access",)),
    ControlMapping(_I, "A.5.30", "ICT readiness for business continuity", ("backup-and-recovery",)),
    ControlMapping(_I, "A.8.2", "Privileged access rights", ("role-based-access", "human-approval-gate")),
    ControlMapping(_I, "A.8.3", "Information access restriction", ("tenant-isolation", "row-level-security")),
    ControlMapping(_I, "A.8.5", "Secure authentication", ("oidc-authentication",)),
    ControlMapping(_I, "A.8.8", "Management of technical vulnerabilities",
                   ("vulnerability-detection", "supply-chain-integrity")),
    ControlMapping(_I, "A.8.10", "Information deletion", ("data-retention",)),
    ControlMapping(_I, "A.8.13", "Information backup", ("backup-and-recovery",)),
    ControlMapping(_I, "A.8.15", "Logging", ("tamper-evident-audit",)),
    ControlMapping(_I, "A.8.16", "Monitoring activities", ("monitoring-telemetry",)),
    ControlMapping(_I, "A.8.24", "Use of cryptography", ("transport-security", "secret-management")),
    ControlMapping(_I, "A.8.25", "Secure development life cycle", ("secure-development",)),
    ControlMapping(_I, "A.8.28", "Secure coding", ("secure-development", "input-sanitization-redaction")),
    ControlMapping(_I, "A.8.32", "Change management", ("change-management",)),
    # NIST CSF 2.0
    ControlMapping(_N, "PR.AA-01", "Identities and credentials are managed", ("oidc-authentication",)),
    ControlMapping(_N, "PR.AA-03", "Users and services are authenticated", ("oidc-authentication",)),
    ControlMapping(_N, "PR.AA-05", "Access permissions follow least privilege",
                   ("role-based-access", "tenant-isolation")),
    ControlMapping(_N, "PR.DS-01", "Data at rest is protected",
                   note="Encryption at rest is delegated to the operator's managed storage; the platform has no evidence."),
    ControlMapping(_N, "PR.DS-02", "Data in transit is protected", ("transport-security",)),
    ControlMapping(_N, "PR.DS-11", "Backups are created, protected and tested", ("backup-and-recovery",)),
    ControlMapping(_N, "PR.PS-04", "Log records are generated and available", ("tamper-evident-audit",)),
    ControlMapping(_N, "PR.PS-06", "Secure software development practices", ("secure-development",)),
    ControlMapping(_N, "DE.CM-09", "Computing assets are monitored", ("monitoring-telemetry",)),
    ControlMapping(_N, "ID.RA-01", "Vulnerabilities are identified", ("vulnerability-detection",)),
    ControlMapping(_N, "ID.RA-05", "Risk is prioritised from threats, vulnerabilities and impact",
                   ("exposure-risk-analysis",)),
    # CIS Critical Security Controls v8
    ControlMapping(_X, "3.3", "Data access control lists", ("tenant-isolation", "row-level-security")),
    ControlMapping(_X, "3.4", "Data retention", ("data-retention",)),
    ControlMapping(_X, "3.10", "Encrypt sensitive data in transit", ("transport-security",)),
    ControlMapping(_X, "3.11", "Encrypt sensitive data at rest",
                   note="Delegated to the operator's managed storage; the platform has no evidence."),
    ControlMapping(_X, "5.4", "Restrict administrator privileges", ("role-based-access",)),
    ControlMapping(_X, "6.3", "Require MFA for externally exposed applications", ("oidc-authentication",)),
    ControlMapping(_X, "6.8", "Define and maintain role-based access control", ("role-based-access",)),
    ControlMapping(_X, "7.1", "Vulnerability management process", ("vulnerability-detection",)),
    ControlMapping(_X, "8.2", "Collect audit logs", ("tamper-evident-audit",)),
    ControlMapping(_X, "11.2", "Perform automated backups", ("backup-and-recovery",)),
    ControlMapping(_X, "11.5", "Test data recovery", ("backup-and-recovery",)),
    ControlMapping(_X, "16.1", "Secure application development process", ("secure-development",)),
    ControlMapping(_X, "16.4", "Third-party software component inventory", ("supply-chain-integrity",)),
)
