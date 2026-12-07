"""Offline, revision-bound customer evidence checks; never a production certificate.

Artifacts and attestations are supplied by the operator. Hash verification detects
changed bytes, not falsified evidence or a forged reviewer identity.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import stat
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path, PurePosixPath
from typing import Literal, Never, get_args, get_origin

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from art_sim.billing.economics import UnitEconomicsScenario, unit_economics
from art_sim.pilot.deployment_check import DeploymentReport
from art_sim.platform.config import RuntimeEnvironment
from art_sim.platform.preflight import PreflightReport, PreflightStatus

MAX_BYTES = 262_144
MAX_AGE = timedelta(days=30)
KINDS = ("static-config", "live-deployment", "identity", "journey", "restore",
         "alerts", "security", "payment", "economics", "commercial")
Kind = Literal["static-config", "live-deployment", "identity", "journey", "restore",
               "alerts", "security", "payment", "economics", "commercial"]
QUALIFICATION = (
    "Checks operator-provided, revision-bound evidence only. Artifact hashes do not "
    "authenticate reviewers, prove statements true, certify production or guarantee profitability."
)


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    @model_validator(mode="before")
    @classmethod
    def strict_true_flags(cls, value: object) -> object:
        if isinstance(value, dict):
            for name, field in cls.model_fields.items():
                if get_origin(field.annotation) is Literal and get_args(field.annotation) == (True,) and value.get(name) is not True:
                    raise ValueError("Attestation flags must be JSON true")
        return value


class EvidenceRecord(_Model):
    kind: Kind
    scope: Literal["customer-deployment"]
    revision: str = Field(pattern=r"^[0-9a-f]{40}$")
    target_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    observed_at: datetime
    responsible: str = Field(min_length=1, max_length=200)
    reference: str = Field(min_length=1, max_length=500)
    artifact: str = Field(min_length=1, max_length=240)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")

    @field_validator("observed_at")
    @classmethod
    def aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Timestamp must be timezone-aware")
        return value

    @field_validator("responsible", "reference")
    @classmethod
    def nonblank(cls, value: str) -> str:
        if not value.strip() or any(ord(char) < 32 for char in value):
            raise ValueError("Evidence attribution must be nonblank text")
        return value


class AcceptanceManifest(_Model):
    format: Literal["art-customer-acceptance-v1"]
    revision: str = Field(pattern=r"^[0-9a-f]{40}$")
    target_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    evidence: tuple[EvidenceRecord, ...] = Field(max_length=10)


class AcceptanceCheck(_Model):
    check: str
    status: Literal["not_run", "passed", "failed"] = "not_run"
    reason: str = "evidence-not-supplied"


class AcceptanceReport(_Model):
    format: Literal["art-customer-acceptance-report-v1"] = "art-customer-acceptance-report-v1"
    mode: Literal["plan", "offline-evaluation"]
    generated_at: datetime
    revision: str | None = None
    target_sha256: str | None = None
    pilot_evidence_complete: bool = False
    commercial_evidence_complete: bool = False
    production_ready: Literal[False] = False
    network_checked: Literal[False] = False
    qualification: str = QUALIFICATION
    checks: tuple[AcceptanceCheck, ...]


class _Identity(_Model):
    kind: Literal["identity"]
    oidc_verified: Literal[True]
    mfa_challenge_exercised: Literal[True]
    foreign_tenant_denied: Literal[True]
    revocation_across_replicas: Literal[True]


class _Journey(_Model):
    kind: Literal["journey"]
    authorized_own_data: Literal[True]
    inventory_imported: Literal[True]
    observation_received: Literal[True]
    incident_investigated: Literal[True]
    stale_verification_denied: Literal[True]
    verification_renewed_with_mfa: Literal[True]
    incident_closed: Literal[True]
    export_integrity_verified: Literal[True]


class _Restore(_Model):
    kind: Literal["restore"]
    isolated_restore: Literal[True]
    audit_verified: Literal[True]
    tenant_rls_verified: Literal[True]
    replay_recovery_verified: Literal[True]
    rpo_seconds: float = Field(strict=True, ge=0, allow_inf_nan=False)
    rto_seconds: float = Field(strict=True, ge=0, allow_inf_nan=False)
    target_rpo_seconds: float = Field(strict=True, ge=0, allow_inf_nan=False)
    target_rto_seconds: float = Field(strict=True, gt=0, allow_inf_nan=False)


class _Alerts(_Model):
    kind: Literal["alerts"]
    outage_detected: Literal[True]
    alert_delivered: Literal[True]
    responsible_acknowledged: Literal[True]


class _Security(_Model):
    kind: Literal["security"]
    independent_review: Literal[True]
    findings_closed: Literal[True]
    reviewed_deployment: Literal[True]


class _Payment(_Model):
    kind: Literal["payment"]
    live_payment_received: Literal[True]
    reconciled: Literal[True]
    webhook_authentication_verified: Literal[True]
    replay_idempotency_verified: Literal[True]
    refund_exercised: Literal[True]
    suspension_exercised: Literal[True]


class _Economics(_Model):
    kind: Literal["economics"]
    costs_observed: Literal[True]
    support_time_recorded: Literal[True]
    observation_days: int = Field(strict=True, ge=1, le=366)
    scenario: UnitEconomicsScenario


class _Commercial(_Model):
    kind: Literal["commercial"]
    paid_pilot_accepted: Literal[True]
    price_validated_with_customer: Literal[True]
    support_and_data_responsibilities_agreed: Literal[True]
    acquisition_channel_measured: Literal[True]


_ARTIFACT_MODELS: dict[str, type[BaseModel]] = {
    "static-config": PreflightReport, "live-deployment": DeploymentReport,
    "identity": _Identity, "journey": _Journey, "restore": _Restore, "alerts": _Alerts,
    "security": _Security, "payment": _Payment, "economics": _Economics, "commercial": _Commercial,
}


class _Invalid(Exception):
    """Fixed reason identifiers only; do not expose paths, bodies or parser errors."""


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field")
        result[key] = value
    return result


def _nonfinite(_: str) -> Never:
    raise ValueError("Nonfinite JSON number")


def _json(raw: bytes) -> object:
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object, parse_constant=_nonfinite)
    except (ValueError, UnicodeError, RecursionError) as error:
        raise _Invalid("invalid-json") from error


def _read(path: Path) -> bytes:
    try:
        for candidate in (path, *path.parents):
            metadata = candidate.lstat()
            if stat.S_ISLNK(metadata.st_mode) or getattr(metadata, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise _Invalid("unsafe-path")
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(descriptor, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise _Invalid("unsafe-path")
            raw = stream.read(MAX_BYTES + 1)
    except (OSError, RuntimeError, ValueError) as error:
        raise _Invalid("artifact-unavailable") from error
    if len(raw) > MAX_BYTES:
        raise _Invalid("byte-budget")
    return raw


def _artifact(root: Path, name: str) -> bytes:
    relative = PurePosixPath(name)
    if (relative.is_absolute() or "\\" in name or ":" in name or ".." in relative.parts
        or not relative.parts or any(part in {"", "."} for part in name.split("/"))):
        raise _Invalid("unsafe-path")
    return _read(root.joinpath(*relative.parts))


def plan_acceptance(*, now: datetime | None = None) -> AcceptanceReport:
    """No filesystem, environment or network access."""
    return AcceptanceReport(mode="plan", generated_at=now or datetime.now(UTC),
        checks=tuple(AcceptanceCheck(check=kind) for kind in KINDS))


def _validate(kind: Kind, data: object, manifest: AcceptanceManifest, observed_at: datetime) -> None:
    try:
        if kind == "static-config":
            report = PreflightReport.model_validate(data)
            required = {"profile", "security-contract", "approval-lifetime", "required-settings",
                        "dependency-contract", "implemented-providers", "sensitive-action-mfa",
                        "cors-origin-authorities", "billing-file-pair"}
            codes = [row.code for row in report.checks]
            if (report.profile is not RuntimeEnvironment.PRODUCTION or not report.configuration_valid
                or not required <= set(codes) or len(codes) != len(set(codes))
                or any(row.status is PreflightStatus.FAIL for row in report.checks)
                or any(row.status is not PreflightStatus.OK for row in report.checks if row.code in required)):
                raise _Invalid("static-contract-failed")
        elif kind == "live-deployment":
            live = DeploymentReport.model_validate(data)
            required_stages = {"health", "identity", "inventory", "operations", "readiness"}
            stages = [row.check for row in live.checks]
            if (live.mode != "live" or not live.network_checked or not live.all_checks_passed
                or live.target_sha256 != manifest.target_sha256
                or set(stages) - required_stages - {f"operations-sample-{i}" for i in range(2, 6)}
                or not required_stages <= set(stages) or len(stages) != len(set(stages))
                or live.requests_attempted != len(stages)
                or live.generated_at.tzinfo is None
                or abs((live.generated_at - observed_at).total_seconds()) > 300
                or live.operations_latency is None
                or len(live.operations_latency.samples) != len(stages) - 4
                or any(not math.isfinite(sample) or sample < 0 for sample in live.operations_latency.samples)
                or any(row.status != "passed" or row.reason != "ok" or row.milliseconds is None
                       or row.http_status != (404 if row.check == "readiness" and live.surface == "edge" else 200)
                       for row in live.checks)):
                raise _Invalid("live-contract-failed")
        elif kind == "restore":
            restore = _Restore.model_validate(data)
            if restore.rpo_seconds > restore.target_rpo_seconds or restore.rto_seconds > restore.target_rto_seconds:
                raise _Invalid("recovery-target-missed")
        elif kind == "economics":
            economics = _Economics.model_validate(data)
            result = unit_economics(economics.scenario)
            # The report is based on recorded operator assumptions, not observed revenue.
            if economics.scenario.paying_customers < 1 or result["monthly_operating_profit"] is None:
                raise _Invalid("economic-evidence-incomplete")
            if Decimal(str(result["monthly_operating_profit"])) <= 0:
                raise _Invalid("economic-scenario-not-positive")
        else:
            _ARTIFACT_MODELS[kind].model_validate(data)
    except _Invalid:
        raise
    except Exception as error:
        raise _Invalid("artifact-contract-invalid") from error


def evaluate_acceptance(path: Path, *, now: datetime | None = None) -> AcceptanceReport:
    """Read only explicitly named local evidence; incomplete/untrusted evidence fails closed."""
    current = now or datetime.now(UTC)
    try:
        absolute = path.absolute()
        manifest = AcceptanceManifest.model_validate(_json(_read(absolute)))
        kinds = [row.kind for row in manifest.evidence]
        if len(kinds) != len(set(kinds)):
            raise _Invalid("duplicate-evidence-kind")
    except Exception as error:  # noqa: BLE001 - untrusted manifests must not expose parser diagnostics
        reason = str(error) if isinstance(error, _Invalid) else "manifest-invalid"
        return AcceptanceReport(mode="offline-evaluation", generated_at=current,
            checks=(AcceptanceCheck(check="manifest", status="failed", reason=reason),))
    checks = []
    for kind in KINDS:
        record = next((row for row in manifest.evidence if row.kind == kind), None)
        if record is None:
            checks.append(AcceptanceCheck(check=kind))
            continue
        try:
            if record.revision != manifest.revision or record.target_sha256 != manifest.target_sha256:
                raise _Invalid("evidence-context-mismatch")
            if record.observed_at > current:
                raise _Invalid("future-evidence")
            if current - record.observed_at > MAX_AGE:
                raise _Invalid("stale-evidence")
            raw = _artifact(absolute.parent, record.artifact)
            if hashlib.sha256(raw).hexdigest() != record.sha256:
                raise _Invalid("artifact-hash-mismatch")
            _validate(record.kind, _json(raw), manifest, record.observed_at)
            checks.append(AcceptanceCheck(check=kind, status="passed", reason="operator-evidence-checked"))
        except Exception as error:  # noqa: BLE001 - untrusted artifacts must not expose paths or bodies
            reason = str(error) if isinstance(error, _Invalid) else "artifact-invalid"
            checks.append(AcceptanceCheck(check=kind, status="failed", reason=reason))
    pilot = all(check.status == "passed" for check in checks[:7])
    return AcceptanceReport(mode="offline-evaluation", generated_at=current, revision=manifest.revision,
        target_sha256=manifest.target_sha256, checks=tuple(checks), pilot_evidence_complete=pilot,
        commercial_evidence_complete=pilot and all(check.status == "passed" for check in checks[7:]))


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> Never:
        self.exit(2, "Invalid acceptance-check arguments; use --help.\n")


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(description=__doc__)
    parser.add_argument("--manifest", type=Path, help="Explicit private local manifest and relative evidence files")
    parser.add_argument("--commercial", action="store_true", help="Require commercial evidence as well as pilot evidence")
    parser.add_argument("--schema", action="store_true", help="Print the manifest JSON schema without reading external state")
    parser.add_argument("--artifact-schema", choices=KINDS, help="Print one evidence artifact schema without reading external state")
    arguments = parser.parse_args(argv)
    if arguments.schema:
        print(json.dumps(AcceptanceManifest.model_json_schema(), indent=2))
        return 0
    if arguments.artifact_schema:
        print(json.dumps(_ARTIFACT_MODELS[arguments.artifact_schema].model_json_schema(), indent=2))
        return 0
    report = evaluate_acceptance(arguments.manifest) if arguments.manifest else plan_acceptance()
    print(report.model_dump_json(indent=2))
    if report.mode == "plan":
        return 0
    return 0 if (report.commercial_evidence_complete if arguments.commercial else report.pilot_evidence_complete) else 2
