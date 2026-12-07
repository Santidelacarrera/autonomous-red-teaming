"""Acceptance evidence is explicit, scoped, bounded and qualified; plans do no I/O."""
from __future__ import annotations

import hashlib
import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from art_sim.pilot.acceptance import MAX_BYTES, evaluate_acceptance, main, plan_acceptance

NOW = datetime(2026, 12, 7, 12, tzinfo=UTC)
REVISION = "a" * 40
TARGET = "b" * 64


def artifacts() -> dict[str, dict[str, Any]]:
    return {
        "static-config": {"profile": "production", "configuration_valid": True, "validation_scope": "static",
            "network_checked": False, "production_ready": False, "checks": [
                {"code": code, "status": "pass", "message": "checked"} for code in (
                    "profile", "security-contract", "approval-lifetime", "required-settings", "dependency-contract",
                    "implemented-providers", "sensitive-action-mfa", "cors-origin-authorities", "billing-file-pair") ]},
        "live-deployment": {"generated_at": NOW.isoformat(), "mode": "live", "surface": "edge",
            "target_sha256": TARGET, "network_checked": True, "requests_attempted": 5, "all_checks_passed": True,
            "production_ready": False, "checks": [{"check": stage, "status": "passed", "reason": "ok",
                "http_status": 404 if stage == "readiness" else 200, "milliseconds": 1.0}
                for stage in ("health", "identity", "inventory", "operations", "readiness")],
            "operations_latency": {"samples": [1.0], "minimum_ms": 1.0, "median_ms": 1.0, "maximum_ms": 1.0}},
        "identity": {"kind": "identity", "oidc_verified": True, "mfa_challenge_exercised": True,
            "foreign_tenant_denied": True, "revocation_across_replicas": True},
        "journey": {"kind": "journey", "authorized_own_data": True, "inventory_imported": True,
            "observation_received": True, "incident_investigated": True, "stale_verification_denied": True,
            "verification_renewed_with_mfa": True, "incident_closed": True, "export_integrity_verified": True},
        "restore": {"kind": "restore", "isolated_restore": True, "audit_verified": True,
            "tenant_rls_verified": True, "replay_recovery_verified": True,
            "rpo_seconds": 30, "rto_seconds": 60, "target_rpo_seconds": 60, "target_rto_seconds": 300},
        "alerts": {"kind": "alerts", "outage_detected": True, "alert_delivered": True, "responsible_acknowledged": True},
        "security": {"kind": "security", "independent_review": True, "findings_closed": True, "reviewed_deployment": True},
        "payment": {"kind": "payment", "live_payment_received": True, "reconciled": True,
            "webhook_authentication_verified": True, "replay_idempotency_verified": True,
            "refund_exercised": True, "suspension_exercised": True},
        "economics": {"kind": "economics", "costs_observed": True, "support_time_recorded": True,
            "observation_days": 30, "scenario": {
                "monthly_price": "500", "discount_percent": "20", "infrastructure_per_customer": "30",
                "runs_per_customer": 100, "cost_per_run": "0.2", "support_hours_per_customer": "1",
                "support_hourly_cost": "40", "payment_fee_percent": "2.5", "payment_fee_per_customer": "0",
                "fixed_monthly_cost": "3000", "paying_customers": 12}},
        "commercial": {"kind": "commercial", "paid_pilot_accepted": True, "price_validated_with_customer": True,
            "support_and_data_responsibilities_agreed": True, "acquisition_channel_measured": True},
    }


def bundle(tmp_path: Path, *, overrides: dict[str, dict[str, Any]] | None = None) -> tuple[Path, dict[str, Any]]:
    evidence = []
    for kind, body in (artifacts() | (overrides or {})).items():
        raw = json.dumps(body).encode()
        (tmp_path / f"{kind}.json").write_bytes(raw)
        evidence.append({"kind": kind, "scope": "customer-deployment", "revision": REVISION,
            "target_sha256": TARGET, "observed_at": NOW.isoformat(), "responsible": "PRIVATE-REVIEWER",
            "reference": "PRIVATE-REFERENCE", "artifact": f"{kind}.json", "sha256": hashlib.sha256(raw).hexdigest()})
    manifest = {"format": "art-customer-acceptance-v1", "revision": REVISION, "target_sha256": TARGET, "evidence": evidence}
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return path, manifest


def test_plan_and_schema_never_read_external_state(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("Offline plan must not inspect files or environment")
    monkeypatch.setattr(Path, "open", forbidden)
    monkeypatch.setattr(os, "getenv", forbidden)
    plan = plan_acceptance(now=NOW)
    assert all(row.status == "not_run" for row in plan.checks) and len(plan.checks) == 10
    assert not plan.pilot_evidence_complete and not plan.commercial_evidence_complete
    assert main([]) == 0
    assert json.loads(capsys.readouterr().out)["mode"] == "plan"
    assert main(["--schema"]) == 0
    assert json.loads(capsys.readouterr().out)["properties"]["revision"]
    assert main(["--artifact-schema", "restore"]) == 0
    assert "rpo_seconds" in json.loads(capsys.readouterr().out)["properties"]


def test_complete_bundle_is_qualified_operator_evidence_and_never_production_certification(tmp_path: Path) -> None:
    path, _ = bundle(tmp_path)
    report = evaluate_acceptance(path, now=NOW)
    assert report.pilot_evidence_complete and report.commercial_evidence_complete, report.model_dump_json()
    assert not report.production_ready and not report.network_checked
    assert all(row.status == "passed" for row in report.checks)
    encoded = report.model_dump_json()
    assert "PRIVATE" not in encoded and str(tmp_path) not in encoded
    assert "authenticate reviewers" in report.qualification and "profitability" in report.qualification


def test_pilot_evidence_does_not_fill_missing_commercial_evidence(tmp_path: Path) -> None:
    path, manifest = bundle(tmp_path)
    manifest["evidence"] = manifest["evidence"][:7]
    path.write_text(json.dumps(manifest), encoding="utf-8")
    report = evaluate_acceptance(path, now=NOW)
    assert report.pilot_evidence_complete and not report.commercial_evidence_complete
    assert all(row.status == "not_run" for row in report.checks[7:])


@pytest.mark.parametrize("field,value,reason", [
    ("revision", "c" * 40, "evidence-context-mismatch"),
    ("target_sha256", "d" * 64, "evidence-context-mismatch"),
    ("observed_at", (NOW + timedelta(seconds=1)).isoformat(), "future-evidence"),
    ("observed_at", (NOW - timedelta(days=31)).isoformat(), "stale-evidence"),
    ("observed_at", "2026-12-07T12:00:00", "manifest-invalid"),
    ("scope", "isolated-compose-production-rehearsal", "manifest-invalid"),
    ("sha256", "0" * 64, "artifact-hash-mismatch"),
    ("artifact", "../PRIVATE.json", "unsafe-path"),
    ("artifact", "C:/PRIVATE.json", "unsafe-path"),
    ("artifact", "folder\\PRIVATE.json", "unsafe-path"),
    ("artifact", "/PRIVATE.json", "unsafe-path"),
])
def test_invalid_evidence_cannot_satisfy_gate_or_expose_private_input(tmp_path: Path, field: str, value: str, reason: str) -> None:
    path, manifest = bundle(tmp_path)
    manifest["evidence"][0][field] = value
    path.write_text(json.dumps(manifest), encoding="utf-8")
    report = evaluate_acceptance(path, now=NOW)
    assert not report.pilot_evidence_complete and not report.commercial_evidence_complete
    assert report.checks[0].reason == reason
    assert "PRIVATE" not in report.model_dump_json()


@pytest.mark.parametrize("kind,mutation", [
    ("static-config", {"configuration_valid": False}),
    ("static-config", {"checks": []}),
    ("static-config", {"profile": "development"}),
    ("live-deployment", {"checks": []}),
    ("live-deployment", {"mode": "plan"}),
    ("live-deployment", {"target_sha256": "0" * 64}),
    ("live-deployment", {"generated_at": (NOW - timedelta(days=1)).isoformat()}),
    ("live-deployment", {"operations_latency": None}),
    ("identity", {"foreign_tenant_denied": False}),
    ("journey", {"authorized_own_data": False}),
    ("restore", {"rto_seconds": 301}),
    ("restore", {"rpo_seconds": 61}),
    ("alerts", {"alert_delivered": False}),
    ("security", {"independent_review": False}),
    ("payment", {"live_payment_received": False}),
    ("economics", {"costs_observed": False}),
    ("commercial", {"paid_pilot_accepted": False}),
])
def test_claimed_passes_do_not_override_failed_artifact_contracts(tmp_path: Path, kind: str, mutation: dict[str, Any]) -> None:
    path, _ = bundle(tmp_path, overrides={kind: artifacts()[kind] | mutation})
    report = evaluate_acceptance(path, now=NOW)
    assert not report.commercial_evidence_complete
    assert next(row for row in report.checks if row.check == kind).status == "failed"


def test_nonpositive_economics_do_not_establish_commercial_completion(tmp_path: Path) -> None:
    body = artifacts()["economics"]
    body["scenario"]["paying_customers"] = 0
    path, _ = bundle(tmp_path, overrides={"economics": body})
    assert not evaluate_acceptance(path, now=NOW).commercial_evidence_complete
    body["scenario"]["paying_customers"] = 1
    path, _ = bundle(tmp_path, overrides={"economics": body})
    assert not evaluate_acceptance(path, now=NOW).commercial_evidence_complete


@pytest.mark.parametrize("raw", [b'{"format":"bad","format":"art-customer-acceptance-v1"}',
    b'{"value":NaN}', b'{"value":Infinity}', b'[' * 1500 + b'0' + b']' * 1500,
    b' ' * (MAX_BYTES + 1)], ids=["duplicate", "nan", "infinity", "deep", "oversize"])
def test_malformed_or_over_budget_manifest_is_a_safe_failure(tmp_path: Path, raw: bytes) -> None:
    path = tmp_path / "PRIVATE.json"
    path.write_bytes(raw)
    report = evaluate_acceptance(path, now=NOW)
    assert report.checks[0].status == "failed" and not report.pilot_evidence_complete
    assert "PRIVATE" not in report.model_dump_json()


def test_duplicate_evidence_kind_is_not_counted_twice(tmp_path: Path) -> None:
    path, manifest = bundle(tmp_path)
    manifest["evidence"][1] = manifest["evidence"][0]
    path.write_text(json.dumps(manifest), encoding="utf-8")
    assert evaluate_acceptance(path, now=NOW).checks[0].reason == "duplicate-evidence-kind"


def test_rehearsal_receipt_cannot_replace_customer_live_check(tmp_path: Path) -> None:
    receipt = {"status": "passed", "scope": "isolated-compose-production-rehearsal", "customer_production_ready": False}
    path, _ = bundle(tmp_path, overrides={"live-deployment": receipt})
    report = evaluate_acceptance(path, now=NOW)
    assert not report.pilot_evidence_complete
    assert report.checks[1].reason == "artifact-contract-invalid"


@pytest.mark.parametrize("value", [1, "true", "yes"])
def test_boolean_attestations_are_not_coerced(tmp_path: Path, value: object) -> None:
    path, _ = bundle(tmp_path, overrides={"identity": artifacts()["identity"] | {"oidc_verified": value}})
    report = evaluate_acceptance(path, now=NOW)
    assert report.checks[2].status == "failed"


def test_unchanged_hash_is_required_even_for_a_previously_passing_artifact(tmp_path: Path) -> None:
    path, _ = bundle(tmp_path)
    (tmp_path / "identity.json").write_text('{"status":"passed"}', encoding="utf-8")
    assert evaluate_acceptance(path, now=NOW).checks[2].reason == "artifact-hash-mismatch"


def test_symlink_artifact_is_refused_even_when_hash_matches(tmp_path: Path) -> None:
    path, _ = bundle(tmp_path)
    original = tmp_path / "identity.json"
    target = tmp_path / "original.json"
    original.rename(target)
    try:
        original.symlink_to(target)
    except OSError:
        if os.name == "nt":
            pytest.skip("Windows account lacks symlink creation privilege")
        raise
    assert evaluate_acceptance(path, now=NOW).checks[2].reason == "unsafe-path"


def test_cli_failed_evaluation_returns_two_without_paths_or_traceback(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--manifest", str(tmp_path / "PRIVATE-absent.json")]) == 2
    output = capsys.readouterr().out
    assert json.loads(output)["checks"][0]["status"] == "failed"
    assert "PRIVATE" not in output and "Traceback" not in output
