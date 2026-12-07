"""Prepare one customer's private billing files without provisioning identities or payments."""

from __future__ import annotations

import argparse
import ctypes
import errno
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tempfile
from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Never

from art_sim.billing.config import MAX_FILE_BYTES, load_plans, load_subscriptions
from art_sim.billing.models import BillingInterval, Subscription
from art_sim.domain.exceptions import ConfigurationError
from art_sim.security.identity import ORGANIZATION_ID_PATTERN

_INSTRUCTIONS = """# Customer onboarding bundle

This is a proposed single-customer billing configuration, not an account, invoice,
payment or identity-provider configuration. No production settings were changed.

1. Review plans.json and subscriptions.json against your commercial records.
2. If adding to an existing deployment, merge this subscription into that deployment's
   complete subscriptions file, preserving every existing organization. Do not replace
   a multi-customer file with this single-customer file.
3. Provision organization/roles in the trusted OIDC provider; verify tenant claims,
   PKCE, MFA and logout using docs/customer-onboarding.md and docs/go-live-checklist.md.
4. Configure both ART_BILLING_PLANS_PATH and ART_BILLING_SUBSCRIPTIONS_PATH in the
   operator's deployment. Use read-only mounts and restart replicas after review.
5. Apply migration head with the separate migration identity and reprovision app-role.sql.
6. Run scripts/check_mvp_readiness.py and scripts/check_pilot_deployment.py against the
   intended installation. Complete own-data acceptance, monitoring and restore drills.

Bundle creation does not activate a provider subscription or prove payment, deployment,
identity, acceptance, profitability or production readiness. Keep these files private.
"""


class OnboardingError(Exception):
    """Fixed diagnostics omit operator identities, paths, prices and parser details."""


@dataclass(frozen=True)
class PreparedOnboarding:
    """Validated proposed artifacts; monetary and identity values stay out of diagnostics."""

    plans: bytes = field(repr=False)
    subscriptions: bytes = field(repr=False)
    future_activation: bool

    def receipt(self, *, published: bool = False) -> dict[str, object]:
        return {
            "format": "art-customer-onboarding-v1",
            "mode": "published" if published else "plan",
            "files_written": 4 if published else 0,
            "plans_sha256": hashlib.sha256(self.plans).hexdigest(),
            "subscriptions_sha256": hashlib.sha256(self.subscriptions).hexdigest(),
            "subscriptions_prepared": 1,
            "future_activation": self.future_activation,
            "identity_provisioned": False,
            "payment_connected": False,
            "production_configuration_changed": False,
            "production_ready": False,
            "qualification": "Proposed single-customer files only; review and install separately, preserving other customers.",
        }


def _link(path: Path) -> bool:
    try:
        return path.is_symlink() or bool(getattr(path, "is_junction", lambda: False)())
    except OSError:
        return True  # An unreadable path cannot be established as a safe local directory.


def _read_plans(path: Path) -> bytes:
    if any(_link(parent) for parent in (path, *path.parents)):
        raise OnboardingError("plans-source-invalid")
    try:
        with path.open("rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise OnboardingError("plans-source-invalid")
            content = stream.read(MAX_FILE_BYTES + 1)
        if not content or len(content) > MAX_FILE_BYTES:
            raise OnboardingError("plans-source-invalid")
        return content
    except OSError as error:
        raise OnboardingError("plans-source-invalid") from error


def prepare_onboarding(
    plans_path: Path, organization: str, plan_id: str, period_anchor: str, *,
    discount_percent: str = "0", interval: str = "monthly", now: datetime | None = None,
) -> PreparedOnboarding:
    """Read bounded operator plans and return a proposal without writes, network or environment access."""
    try:
        if re.fullmatch(ORGANIZATION_ID_PATTERN, organization) is None:
            raise OnboardingError("organization-invalid")
        content = _read_plans(plans_path)
        plans = load_plans(plans_path)
        if _read_plans(plans_path) != content:
            raise OnboardingError("plans-source-changed")
        if not any(plan.plan_id == plan_id for plan in plans):
            raise OnboardingError("plan-not-found")
        anchor = datetime.fromisoformat(period_anchor)
        if anchor.utcoffset() is None:
            raise OnboardingError("subscription-invalid")
        discount = Decimal(discount_percent)
        if not discount.is_finite():
            raise OnboardingError("subscription-invalid")
        subscription = Subscription(organization, plan_id, anchor,
                                    interval=BillingInterval(interval), discount_percent=discount)
        current = now or datetime.now(UTC)
        if current.utcoffset() is None:
            raise OnboardingError("subscription-invalid")
        encoded = (json.dumps({"subscriptions": [{
            "organization_id": subscription.organization_id,
            "plan_id": subscription.plan_id,
            "period_anchor": subscription.period_anchor.isoformat(),
            "status": subscription.status.value,
            "interval": subscription.interval.value,
            "discount_percent": str(subscription.discount_percent),
        }]}, indent=2, allow_nan=False) + "\n").encode("utf-8")
        return PreparedOnboarding(content, encoded, anchor > current)
    except OnboardingError:
        raise
    except (ConfigurationError, ValueError, TypeError, InvalidOperation) as error:
        raise OnboardingError("subscription-or-plans-invalid") from error


def _new_file(path: Path, content: bytes) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())


def _rename_new(source: Path, target: Path) -> None:
    """Atomic no-replace directory publication; fail closed on unsupported platforms."""
    if os.name == "nt":
        os.rename(source, target)  # Windows rename refuses even an empty existing target.
        return
    if not sys.platform.startswith("linux"):
        raise OnboardingError("atomic-publication-unavailable")
    library = ctypes.CDLL(None, use_errno=True)
    rename = getattr(library, "renameat2", None)
    if rename is None:
        raise OnboardingError("atomic-publication-unavailable")
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(-100, os.fsencode(source), -100, os.fsencode(target), 1) != 0:
        error = ctypes.get_errno()
        if error == errno.EEXIST:
            raise FileExistsError(error, "Output already exists")
        raise OSError(error, "Atomic publication failed")


def publish_onboarding(prepared: PreparedOnboarding, output_dir: Path) -> dict[str, object]:
    """Install one new private bundle atomically; never update a live configuration or overwrite files."""
    target = output_dir.absolute()
    if target.name in {"", ".", ".."} or any(_link(path) for path in (target, *target.parents)):
        raise OnboardingError("output-directory-invalid")
    if target.exists() or not target.parent.is_dir():
        raise OnboardingError("output-directory-unavailable")
    temporary: Path | None = None
    try:
        temporary = Path(tempfile.mkdtemp(prefix=".art-onboarding-", dir=target.parent))
        if os.name == "posix":
            temporary.chmod(0o700)
        _new_file(temporary / "plans.json", prepared.plans)
        _new_file(temporary / "subscriptions.json", prepared.subscriptions)
        # Revalidate the exact files that will be published, not just the earlier source snapshot.
        plans = load_plans(temporary / "plans.json")
        if len(load_subscriptions(temporary / "subscriptions.json", plans)) != 1:
            raise OnboardingError("subscription-invalid")
        receipt = prepared.receipt(published=True)
        _new_file(temporary / "receipt.json", (json.dumps(receipt, indent=2) + "\n").encode("utf-8"))
        _new_file(temporary / "NEXT_STEPS.md", _INSTRUCTIONS.encode("utf-8"))
        if any(_link(path) for path in (target, *target.parents)):
            raise OnboardingError("output-directory-invalid")
        _rename_new(temporary, target)
        temporary = None
        return receipt
    except OnboardingError:
        raise
    except (OSError, ConfigurationError) as error:
        raise OnboardingError("publication-failed") from error
    finally:
        # Only our checked absolute mkdtemp path is removed; never a caller-supplied directory.
        if (temporary is not None and temporary.name.startswith(".art-onboarding-")
            and temporary.parent == target.parent
            and not any(_link(path) for path in (temporary, *temporary.parents))
            and temporary.resolve(strict=True).parent == target.parent.resolve(strict=True)):
            shutil.rmtree(temporary)


class _SafeParser(argparse.ArgumentParser):
    def error(self, message: str) -> Never:
        self.exit(2, "Invalid onboarding arguments; use --help.\n")


def main(argv: list[str] | None = None) -> int:
    parser = _SafeParser(description=__doc__)
    parser.add_argument("--plans", type=Path, required=True, help="Existing operator-defined plans JSON")
    parser.add_argument("--organization", required=True)
    parser.add_argument("--plan-id", required=True)
    parser.add_argument("--period-anchor", required=True, help="Timezone-aware ISO timestamp; day must be 1..28")
    parser.add_argument("--discount-percent", default="0")
    parser.add_argument("--interval", choices=[value.value for value in BillingInterval], default="monthly")
    parser.add_argument("--output-dir", type=Path, help="Explicitly publish into a new private directory")
    arguments = parser.parse_args(argv)
    try:
        prepared = prepare_onboarding(arguments.plans, arguments.organization, arguments.plan_id,
            arguments.period_anchor, discount_percent=arguments.discount_percent, interval=arguments.interval)
        receipt = publish_onboarding(prepared, arguments.output_dir) if arguments.output_dir else prepared.receipt()
    except OnboardingError as error:
        print(json.dumps({"format": "art-customer-onboarding-v1", "status": "failed", "reason": str(error),
                          "production_ready": False, "production_configuration_changed": False}))
        return 2
    except (OSError, RuntimeError):
        print(json.dumps({"format": "art-customer-onboarding-v1", "status": "failed", "reason": "local-files-unavailable",
                          "production_ready": False, "production_configuration_changed": False}))
        return 2
    print(json.dumps(receipt, indent=2))
    return 0
