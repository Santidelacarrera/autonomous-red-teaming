"""Offline preflight failure, redaction, metadata, and configuration recovery contracts."""

from __future__ import annotations

import os
import socket
from pathlib import Path
from typing import Any

import pytest
from dotenv import dotenv_values

from art_sim.platform.config import RuntimeEnvironment
from art_sim.platform.preflight import PreflightStatus, inspect_mvp_configuration, main


@pytest.fixture
def production(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for name in tuple(os.environ):
        if name.startswith(("ART_", "AWS_", "VAULT_")):
            monkeypatch.delenv(name)
    root = Path(__file__).resolve().parents[2]
    for name, value in dotenv_values(root / ".env.production.example").items():
        if value is not None:
            monkeypatch.setenv(name, value)
    monkeypatch.setenv("ART_RATE_LIMIT_ENDPOINT", "rediss://limit.internal:6379/0")
    monkeypatch.setenv("ART_OTLP_ENDPOINT", "https://telemetry.internal:4318")
    monkeypatch.setenv("ART_SECRETS_DIR", str(tmp_path))
    for name in (
        "ART_SIM_APPROVAL_SECRET", "ART_DATABASE_DSN", "ART_BROKER_CREDENTIAL", "ART_OIDC_CLIENT_SECRET"
    ):
        (tmp_path / name).write_text("not-loaded-by-preflight", encoding="utf-8")


def _failed_codes() -> set[str]:
    return {check.code for check in inspect_mvp_configuration().checks if check.status is PreflightStatus.FAIL}


def test_valid_configuration_is_never_reported_as_live_readiness(production: None) -> None:
    report = inspect_mvp_configuration(check_files=True)
    assert report.configuration_valid, report.model_dump_json()
    assert report.validation_scope == "static"
    assert not report.network_checked
    assert not report.production_ready
    assert {check.code for check in report.checks if check.status is PreflightStatus.UNVERIFIED} == {
        "live-dependencies", "edge-isolation", "persistent-evidence", "restore-drill"
    }


def test_stripe_is_opt_in_and_live_requires_additional_authorization(production: None, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ART_STRIPE_MODE", "live")
    assert {"stripe-mode", "stripe-reconciliation-config"} <= _failed_codes()
    monkeypatch.setenv("ART_STRIPE_ALLOW_LIVE", "true")
    monkeypatch.setenv("ART_STRIPE_API_KEY_SECRET_NAME", "private-key-reference")
    monkeypatch.setenv("ART_STRIPE_WEBHOOK_SECRET_NAME", "private-hook-reference")
    monkeypatch.setenv("ART_BILLING_PLANS_PATH", "/private/plans.json")
    monkeypatch.setenv("ART_BILLING_SUBSCRIPTIONS_PATH", "/private/subscriptions.json")
    monkeypatch.setenv("ART_STRIPE_PRICE_PLAN_MAP", '{"price_fixture":"paid"}')
    report = inspect_mvp_configuration()
    assert report.configuration_valid and not report.network_checked
    assert "private-key-reference" not in report.model_dump_json()
    monkeypatch.setenv("ART_STRIPE_PRICE_PLAN_MAP", '{"price_fixture":"paid","price_fixture":"enterprise"}')
    assert "stripe-reconciliation-config" in _failed_codes()


def test_default_has_no_file_reads_or_network(
    production: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    def forbidden(*args: Any, **kwargs: Any) -> Any:
        pytest.fail("Preflight must not load files or connect to external services")

    monkeypatch.setattr(Path, "read_text", forbidden)
    monkeypatch.setattr(Path, "stat", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    assert inspect_mvp_configuration().configuration_valid


def test_metadata_mode_does_not_read_secret_values(
    production: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    def forbidden(*args: Any, **kwargs: Any) -> Any:
        pytest.fail("Metadata inspection must never read secret contents")

    monkeypatch.setattr(Path, "read_text", forbidden)
    monkeypatch.setattr(Path, "read_bytes", forbidden)
    assert inspect_mvp_configuration(check_files=True).configuration_valid


def test_reports_all_missing_setting_names_without_echoing_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for name in tuple(os.environ):
        if name.startswith(("ART_", "AWS_", "VAULT_")):
            monkeypatch.delenv(name)
    report = inspect_mvp_configuration()
    required = next(check for check in report.checks if check.code == "required-settings")
    assert not report.configuration_valid
    assert "ART_OIDC_ISSUER" in required.settings
    assert "ART_OTLP_ENDPOINT" in required.settings
    assert "ART_DATABASE_DSN_SECRET_NAME" in required.settings
    assert "ART_SIMULATION_RETENTION_DAYS" in required.settings


@pytest.mark.parametrize(
    ("setting", "value", "code"),
    [
        ("ART_BROKER_PROVIDER", "kafka", "implemented-providers"),
        ("ART_DATABASE_PROVIDER", "equivalent", "implemented-providers"),
        ("ART_SECRET_PROVIDER", "gcp_secret_manager", "implemented-providers"),
        ("ART_TELEMETRY_PROVIDER", "prometheus", "implemented-providers"),
        ("ART_AUDIT_PROVIDER", "immutable_store", "implemented-providers"),
        ("ART_RATE_LIMIT_PROVIDER", "service_mesh", "implemented-providers"),
        ("ART_DATABASE_POOL_MAX", "1", "dependency-contract"),
        ("ART_CHECKPOINT_RETENTION_DAYS", "0", "dependency-contract"),
        ("ART_AUDIT_ARCHIVE_AFTER_DAYS", "365", "dependency-contract"),
        ("ART_MAX_REQUEST_BYTES", "999999999", "dependency-contract"),
        ("ART_TLS_TERMINATED_UPSTREAM", "false", "dependency-contract"),
        ("ART_MFA_REQUIRED_FOR_SENSITIVE_ACTIONS", "false", "sensitive-action-mfa"),
        ("ART_OIDC_MFA_CLAIM", "", "security-contract"),
        ("ART_HSTS_ENABLED", "false", "security-contract"),
        ("ART_RATE_LIMIT_ENABLED", "false", "security-contract"),
        ("ART_APPROVAL_TTL_SECONDS", "0", "approval-lifetime"),
        ("ART_ENV", "development", "profile"),
        ("ART_CORS_ALLOWED_ORIGINS", "https://user:credential@console.example", "cors-origin-authorities"),
        ("ART_CORS_ALLOWED_ORIGINS", "https://console.example?query", "cors-origin-authorities"),
        ("ART_BILLING_PLANS_PATH", "/missing/plans.json", "billing-file-pair"),
        ("ART_RATE_LIMIT_ENDPOINT", "https://wrong.internal", "endpoint-rate_limit_endpoint"),
        ("ART_OTLP_ENDPOINT", "https://", "endpoint-otlp_endpoint"),
        ("ART_OIDC_ISSUER", "https://user:credential@identity.example", "endpoint-oidc_issuer"),
        ("ART_OIDC_JWKS_URL", "https://identity.example:bad/jwks", "endpoint-oidc_jwks_url"),
        ("ART_OIDC_JWKS_URL", "https://identity.example/jwks#fragment", "endpoint-oidc_jwks_url"),
    ],
)
def test_invalid_configuration_is_actionable(
    production: None, monkeypatch: pytest.MonkeyPatch, setting: str, value: str, code: str
) -> None:
    monkeypatch.setenv(setting, value)
    assert code in _failed_codes()


def test_invalid_values_and_credentials_never_appear_in_json_or_text(
    production: None, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    marker = "CONFIDENTIAL-DO-NOT-PRINT"
    monkeypatch.setenv("ART_OIDC_ISSUER", "https://user:" + marker + "@identity.internal")
    monkeypatch.setenv("ART_DATABASE_POOL_MAX", marker)
    monkeypatch.setenv("ART_RATE_LIMIT_ENDPOINT", "rediss://user:" + marker + "@limiter.internal/0")
    monkeypatch.setenv("VAULT_TOKEN", marker)
    for format_name in ("json", "text"):
        assert main(["--format", format_name]) == 2
        output = capsys.readouterr().out
        assert marker not in output
        assert "user:" not in output
        assert "Traceback" not in output


def test_configuration_recovery_has_no_cached_results_or_environment_mutation(
    production: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ART_DATABASE_POOL_MAX", "0")
    before = dict(os.environ)
    assert not inspect_mvp_configuration().configuration_valid
    assert dict(os.environ) == before
    monkeypatch.setenv("ART_DATABASE_POOL_MAX", "20")
    assert inspect_mvp_configuration().configuration_valid


@pytest.mark.parametrize("kind", ["missing", "empty", "directory", "too-large"])
def test_mount_metadata_failures(
    production: None, tmp_path: Path, kind: str
) -> None:
    target = tmp_path / "ART_SIM_APPROVAL_SECRET"
    target.unlink()
    if kind == "empty":
        target.touch()
    elif kind == "directory":
        target.mkdir()
    elif kind == "too-large":
        target.write_bytes(b"x" * 65_537)
    assert not inspect_mvp_configuration(check_files=True).configuration_valid
    assert inspect_mvp_configuration().configuration_valid


def test_mount_projection_and_external_escape(
    production: None, tmp_path: Path
) -> None:
    target = tmp_path / "ART_SIM_APPROVAL_SECRET"
    target.unlink()
    nested = tmp_path / "..generation"
    nested.mkdir()
    (nested / target.name).write_text("projected", encoding="utf-8")
    try:
        target.symlink_to(nested / target.name)
    except OSError:
        if os.name == "nt":
            pytest.skip("Windows account lacks symlink creation privilege")
        raise
    assert inspect_mvp_configuration(check_files=True).configuration_valid
    target.unlink()
    target.symlink_to(tmp_path.parent)
    assert not inspect_mvp_configuration(check_files=True).configuration_valid


def test_external_secret_providers_are_static_only(
    production: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ART_SECRET_PROVIDER", "aws_secrets_manager")
    monkeypatch.delenv("AWS_REGION", raising=False)
    monkeypatch.delenv("AWS_DEFAULT_REGION", raising=False)
    assert "secret-region" in _failed_codes()
    monkeypatch.setenv("AWS_REGION", "eu-west-1")
    assert inspect_mvp_configuration(check_files=True).configuration_valid
    monkeypatch.setenv("ART_SECRET_PROVIDER", "hashicorp_vault")
    monkeypatch.setenv("VAULT_ADDR", "http://insecure.internal")
    monkeypatch.setenv("VAULT_TOKEN", "private-token")
    assert "vault-contract" in _failed_codes()
    monkeypatch.setenv("VAULT_ADDR", "https://vault.internal")
    assert inspect_mvp_configuration().configuration_valid


def test_development_is_explicitly_a_demonstration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for name in tuple(os.environ):
        if name.startswith("ART_"):
            monkeypatch.delenv(name)
    report = inspect_mvp_configuration(RuntimeEnvironment.DEVELOPMENT)
    assert report.configuration_valid
    assert not report.production_ready
    assert any(check.code == "development-boundary" and check.status is PreflightStatus.WARNING
               for check in report.checks)
