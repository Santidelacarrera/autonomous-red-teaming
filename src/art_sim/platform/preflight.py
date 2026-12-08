"""Read-only, offline MVP configuration diagnostics with no secret-value output.

Passing this check proves only the local startup contract. It never builds adapters,
fetches JWKS/secrets, connects to a database, creates files, or asserts go-live readiness.
"""

from __future__ import annotations

import argparse
import os
import re
import stat
from enum import StrEnum
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict

from art_sim.billing.reconciliation import strict_json
from art_sim.domain.exceptions import ConfigurationError
from art_sim.platform.config import RuntimeEnvironment, approval_ttl_from_environment
from art_sim.platform.production_config import ProductionDependencySettings
from art_sim.security.config import SecuritySettings

_REQUIRED = (
    "ART_OIDC_ISSUER", "ART_OIDC_AUDIENCE", "ART_OIDC_JWKS_URL",
    "ART_CORS_ALLOWED_ORIGINS", "ART_AUDIT_RETENTION_DAYS", "ART_BROKER_PROVIDER",
    "ART_BROKER_ENDPOINT", "ART_BROKER_QUEUE", "ART_BROKER_CREDENTIAL_SECRET_NAME",
    "ART_DATABASE_DSN_SECRET_NAME", "ART_SECRET_PROVIDER", "ART_APPROVAL_SECRET_NAME",
    "ART_AUDIT_PROVIDER", "ART_TELEMETRY_PROVIDER", "ART_RATE_LIMIT_PROVIDER",
    "ART_SIMULATION_RETENTION_DAYS", "ART_RESULT_RETENTION_DAYS",
    "ART_CHECKPOINT_RETENTION_DAYS", "ART_DEAD_LETTER_RETENTION_DAYS",
    "ART_TELEMETRY_RETENTION_DAYS", "ART_TLS_TERMINATED_UPSTREAM",
    "ART_TRUSTED_PROXY_HOPS", "ART_RATE_LIMIT_ENDPOINT", "ART_OTLP_ENDPOINT",
)
_SUPPORTED = {
    "ART_BROKER_PROVIDER": {"redis_streams"},
    "ART_DATABASE_PROVIDER": {"postgresql"},
    "ART_SECRET_PROVIDER": {"mounted", "aws_secrets_manager", "hashicorp_vault"},
    "ART_AUDIT_PROVIDER": {"jsonl_file"},
    "ART_TELEMETRY_PROVIDER": {"otlp"},
    "ART_RATE_LIMIT_PROVIDER": {"redis"},
}
_SECRET_REFS = (
    "ART_APPROVAL_SECRET_NAME", "ART_DATABASE_DSN_SECRET_NAME",
    "ART_BROKER_CREDENTIAL_SECRET_NAME", "ART_OIDC_CLIENT_SECRET_NAME",
)


class PreflightStatus(StrEnum):
    """Configuration outcomes; unverified items require deployed evidence."""

    OK = "pass"
    FAIL = "fail"
    WARNING = "warning"
    UNVERIFIED = "unverified"


class PreflightCheck(BaseModel):
    """A fixed diagnostic containing setting names, never their values."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    code: str
    status: PreflightStatus
    message: str
    settings: tuple[str, ...] = ()


class PreflightReport(BaseModel):
    """A static startup assessment, deliberately distinct from service readiness."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    profile: RuntimeEnvironment
    configuration_valid: bool
    validation_scope: Literal["static"] = "static"
    network_checked: Literal[False] = False
    production_ready: Literal[False] = False
    checks: tuple[PreflightCheck, ...]


def _valid_url(value: str, schemes: set[str], *, credentials: bool = False) -> bool:
    try:
        parsed = urlsplit(value)
        return bool(
            value and not any(character.isspace() or ord(character) < 32 for character in value)
            and parsed.scheme in schemes and parsed.hostname and parsed.port != 0
            and not parsed.fragment
            and (credentials or (parsed.username is None and parsed.password is None))
        )
    except ValueError:
        return False


def _mounted_files_valid() -> bool:
    """Inspect metadata only; reject missing/escaping/non-regular projected targets."""
    try:
        base = Path(os.environ["ART_SECRETS_DIR"]).resolve(strict=True)
        if not base.is_dir():
            return False
        for setting in (*_SECRET_REFS, *(_STRIPE_REFS if os.getenv("ART_STRIPE_MODE", "off") != "off" else ())):
            name = os.getenv(setting)
            if not name:
                continue
            if not re.fullmatch(r"[A-Za-z0-9_.-]{3,256}", name) or ".." in name:
                return False
            target = (base / name).resolve(strict=True)
            if not target.is_relative_to(base):
                return False
            metadata = target.stat()
            if (
                not stat.S_ISREG(metadata.st_mode)
                or not 0 < metadata.st_size <= 65_536
            ):
                return False
        return True
    except (KeyError, OSError, RuntimeError, ValueError):
        return False


_STRIPE_REFS = ("ART_STRIPE_API_KEY_SECRET_NAME", "ART_STRIPE_WEBHOOK_SECRET_NAME")


def _stripe_configuration_valid() -> bool:
    try:
        mapping = strict_json(os.getenv("ART_STRIPE_PRICE_PLAN_MAP", "").encode())
        return bool(mapping) and len(mapping) <= 1000 and all(
            re.fullmatch(r"price_[A-Za-z0-9]{1,128}", key) is not None
            and isinstance(plan, str) and 1 <= len(plan) <= 128 for key, plan in mapping.items()
        ) and all(bool(os.getenv(name, "").strip()) for name in (*_STRIPE_REFS,
            "ART_BILLING_PLANS_PATH", "ART_BILLING_SUBSCRIPTIONS_PATH"))
    except (ValueError, TypeError):
        return False


def inspect_mvp_configuration(
    profile: RuntimeEnvironment = RuntimeEnvironment.PRODUCTION, *, check_files: bool = False
) -> PreflightReport:
    """Check the current process environment without changing it or contacting services."""
    checks: list[PreflightCheck] = []

    def add(code: str, valid: bool, message: str, settings: tuple[str, ...] = ()) -> None:
        checks.append(PreflightCheck(
            code=code, status=PreflightStatus.OK if valid else PreflightStatus.FAIL,
            message=message, settings=settings,
        ))

    add("profile", os.getenv("ART_ENV", profile.value) == profile.value,
        "ART_ENV must match the explicitly selected preflight profile.", ("ART_ENV",))
    try:
        security = SecuritySettings.from_environment(profile)
    except (ConfigurationError, ValueError, TypeError):
        security = None
    add("security-contract", security is not None,
        "Validate OIDC, CORS, HSTS, rate limits, proxy hops and MFA claims; "
        "diagnostics deliberately omit parser errors containing configuration values.",
        ("ART_AUTH_MODE", "ART_AUTH_PROVIDER", "ART_OIDC_ISSUER", "ART_OIDC_AUDIENCE",
         "ART_OIDC_JWKS_URL", "ART_CORS_ALLOWED_ORIGINS", "ART_HSTS_ENABLED",
         "ART_RATE_LIMIT_ENABLED", "ART_TRUSTED_PROXY_HOPS", "ART_OIDC_MFA_CLAIM",
         "ART_OIDC_MFA_VALUES"))
    try:
        approval_ttl_from_environment(None if profile is RuntimeEnvironment.DEVELOPMENT else 86_400)
        valid_approval_lifetime = True
    except ConfigurationError:
        valid_approval_lifetime = False
    add("approval-lifetime", valid_approval_lifetime,
        "Explicit approval lifetime must be an integer from 60 to 2592000 seconds; "
        "production defaults to a bounded 86400-second review window.",
        ("ART_APPROVAL_TTL_SECONDS",))
    if profile is not RuntimeEnvironment.DEVELOPMENT:
        missing = tuple(name for name in _REQUIRED if not os.getenv(name, "").strip())
        add("required-settings", not missing, "Configure every listed missing startup setting.", missing)
        try:
            ProductionDependencySettings.from_environment()
            valid_dependencies = True
        except (ConfigurationError, ValueError, TypeError):
            valid_dependencies = False
        add("dependency-contract", valid_dependencies,
            "Validate pool and broker bounds, distinct secret references, TLS, request size "
            "and all retention budgets using the production startup models.",
            ("ART_DATABASE_POOL_MIN", "ART_DATABASE_POOL_MAX", "ART_MAX_REQUEST_BYTES",
             "ART_DATABASE_CONNECT_TIMEOUT_SECONDS", "ART_DATABASE_STATEMENT_TIMEOUT_SECONDS",
             "ART_BROKER_TIMEOUT_SECONDS", "ART_BROKER_VISIBILITY_SECONDS",
             "ART_BROKER_MAX_IN_FLIGHT", "ART_BROKER_MAX_DELIVERY_ATTEMPTS",
             "ART_TLS_TERMINATED_UPSTREAM", "ART_AUDIT_RETENTION_DAYS",
             "ART_AUDIT_ARCHIVE_AFTER_DAYS", "ART_SIMULATION_RETENTION_DAYS",
             "ART_RESULT_RETENTION_DAYS", "ART_CHECKPOINT_RETENTION_DAYS",
             "ART_DEAD_LETTER_RETENTION_DAYS", "ART_TELEMETRY_RETENTION_DAYS"))
        unsupported = tuple(
            name for name, supported in _SUPPORTED.items()
            if os.getenv(name, "postgresql" if name == "ART_DATABASE_PROVIDER" else "").strip()
            not in supported
        )
        add("implemented-providers", not unsupported,
            "Select adapters implemented by the production composition; a declared provider "
            "family alone is insufficient.", unsupported)
        add("sensitive-action-mfa", bool(security and security.mfa_required_for_sensitive_actions),
            "The pilot baseline requires MFA on sensitive actions with a trusted IdP claim contract.",
            ("ART_MFA_REQUIRED_FOR_SENSITIVE_ACTIONS", "ART_OIDC_MFA_CLAIM", "ART_OIDC_MFA_VALUES"))
        origins = tuple(origin.strip() for origin in os.getenv("ART_CORS_ALLOWED_ORIGINS", "").split(",")
                        if origin.strip())
        add("cors-origin-authorities", bool(origins) and all(
            _valid_url(origin, {"https"}) and not urlsplit(origin).path
            and not urlsplit(origin).query for origin in origins
        ), "CORS entries must be HTTPS origins with valid authorities and no credentials, paths or query.",
            ("ART_CORS_ALLOWED_ORIGINS",))
        add("billing-file-pair", bool(os.getenv("ART_BILLING_PLANS_PATH"))
            == bool(os.getenv("ART_BILLING_SUBSCRIPTIONS_PATH")),
            "Optional plans and subscriptions paths must be configured together; their JSON "
            "and customer/price correctness remain startup and operator checks.",
            ("ART_BILLING_PLANS_PATH", "ART_BILLING_SUBSCRIPTIONS_PATH"))
        stripe_mode = os.getenv("ART_STRIPE_MODE", "off")
        add("stripe-mode", stripe_mode in {"off", "test", "live"}
            and (stripe_mode != "live" or os.getenv("ART_STRIPE_ALLOW_LIVE") == "true"),
            "Provider reconciliation is opt-in; live mode also requires explicit live authorization.",
            ("ART_STRIPE_MODE", "ART_STRIPE_ALLOW_LIVE"))
        if stripe_mode != "off":
            add("stripe-reconciliation-config", _stripe_configuration_valid(),
                "Configure both billing files, provider secret references and a nonempty price-to-plan map; "
                "actual provider ownership, payment and webhook delivery remain unverified.",
                (*_STRIPE_REFS, "ART_STRIPE_PRICE_PLAN_MAP", "ART_BILLING_PLANS_PATH", "ART_BILLING_SUBSCRIPTIONS_PATH"))
        for name, schemes, credentials in (
            ("ART_OIDC_ISSUER", {"https"}, False),
            ("ART_OIDC_JWKS_URL", {"https"}, False),
            ("ART_BROKER_ENDPOINT", {"redis", "rediss"}, False),
            ("ART_RATE_LIMIT_ENDPOINT", {"redis", "rediss"}, True),
            ("ART_OTLP_ENDPOINT", {"http", "https"}, False),
        ):
            add("endpoint-" + name.lower().removeprefix("art_"),
                _valid_url(os.getenv(name, ""), schemes, credentials=credentials),
                "Provide a valid endpoint with an authority, supported scheme and no fragment; "
                "public endpoints must not embed credentials.", (name,))
        if os.getenv("ART_OTLP_HEALTH_URL"):
            add("telemetry-health-endpoint",
                _valid_url(os.environ["ART_OTLP_HEALTH_URL"], {"http", "https"}),
                "The optional telemetry health URL must be a valid credential-free HTTP(S) URL.",
                ("ART_OTLP_HEALTH_URL",))
        provider_name = os.getenv("ART_SECRET_PROVIDER")
        if provider_name == "mounted":
            add("mounted-secret-location", bool(os.getenv("ART_SECRETS_DIR", "").strip()),
                "Set the existing read-only secrets mount directory.", ("ART_SECRETS_DIR",))
            checks.append(PreflightCheck(
                code="mounted-secret-metadata",
                status=(PreflightStatus.OK if _mounted_files_valid() else PreflightStatus.FAIL)
                if check_files else PreflightStatus.UNVERIFIED,
                message="With --check-files inspect mount containment, presence, regular-file "
                "type and byte bounds only; secret contents and validity remain unverified.",
                settings=("ART_SECRETS_DIR", *_SECRET_REFS),
            ))
        elif provider_name == "aws_secrets_manager":
            add("secret-region", bool((os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION") or "").strip()),
                "Configure the secret region; workload identity permissions require live verification.",
                ("AWS_REGION", "AWS_DEFAULT_REGION"))
        elif provider_name == "hashicorp_vault":
            add("vault-contract", bool(os.getenv("VAULT_TOKEN"))
                and _valid_url(os.getenv("VAULT_ADDR", ""), {"https"}),
                "Provide the Vault credential and HTTPS address; policies are not checked offline.",
                ("VAULT_ADDR", "VAULT_TOKEN"))
    else:
        checks.append(PreflightCheck(
            code="development-boundary", status=PreflightStatus.WARNING,
            message="Development identity and local storage are for an isolated demonstration; "
            "select production and rerun before an external pilot.",
        ))
    for code, message in (
        ("live-dependencies", ("Run authenticated /readiness in the deployment: prove OIDC/JWKS, "
         "secret contents, PostgreSQL least-privilege role/RLS and schema at migration head, "
         "shared Redis, workers, audit sink and telemetry connectivity.")),
        ("edge-isolation", ("Verify TLS termination, trusted proxy count, tenant isolation, "
         "IdP MFA semantics, token revocation across replicas and private service networking.")),
        ("persistent-evidence", ("Verify durable independent API/worker audit paths, archive "
         "permissions and retention scheduling using a disposable expired dataset.")),
        ("restore-drill", ("Restore database and evidence backups into an isolated environment; "
         "record achieved RPO/RTO and verify tenant-scoped reads, audit chains and replay recovery.")),
    ):
        checks.append(PreflightCheck(code=code, status=PreflightStatus.UNVERIFIED, message=message))
    return PreflightReport(
        profile=profile, configuration_valid=all(check.status is not PreflightStatus.FAIL for check in checks),
        checks=tuple(checks),
    )


def main(argv: list[str] | None = None) -> int:
    """Emit redacted diagnostics; exit 0 means valid static configuration, never go-live proof."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=[profile.value for profile in RuntimeEnvironment],
                        default=RuntimeEnvironment.PRODUCTION.value)
    parser.add_argument("--check-files", action="store_true", help="Inspect mounted-file metadata only")
    parser.add_argument("--format", choices=["json", "text"], default="json")
    arguments = parser.parse_args(argv)
    report = inspect_mvp_configuration(RuntimeEnvironment(arguments.profile), check_files=arguments.check_files)
    if arguments.format == "json":
        print(report.model_dump_json(indent=2))
    else:
        print(f"Static configuration valid: {report.configuration_valid}; production readiness: unverified")
        for check in report.checks:
            print(f"[{check.status}] {check.code}: {check.message}")
            if check.settings:
                print("  Settings: " + ", ".join(check.settings))
    return 0 if report.configuration_valid else 2
