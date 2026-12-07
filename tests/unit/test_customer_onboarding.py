"""Offline customer proposals never update live files or imply a provisioned account."""

from __future__ import annotations

import json
import os
import stat
import tempfile
from datetime import UTC, datetime
from pathlib import Path

import pytest

from art_sim.billing import load_plans, load_subscriptions
from art_sim.billing import onboarding as module
from art_sim.billing.onboarding import OnboardingError, main, prepare_onboarding, publish_onboarding

NOW = datetime(2026, 12, 7, tzinfo=UTC)
ANCHOR = "2026-12-01T00:00:00+00:00"
PRIVATE = "PRIVATE-CUSTOMER"


@pytest.fixture
def plans(tmp_path: Path) -> Path:
    path = tmp_path / "existing-plans.json"
    path.write_text(json.dumps({"plans": [{"plan_id": "operator-plan", "name": "Operator choice",
        "limits": {"simulation_run": 20}, "monthly_price": "123.45"}]}), encoding="utf-8")
    return path


def test_default_cli_is_a_redacted_offline_plan_without_writes(
    plans: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch,
) -> None:
    before = {path.name: path.read_bytes() for path in plans.parent.iterdir()}

    def forbidden(*args: object, **kwargs: object) -> None:
        pytest.fail("Planning must not create output, read environment or contact services")

    monkeypatch.setattr(tempfile, "mkdtemp", forbidden)
    monkeypatch.setattr(os, "getenv", forbidden)
    assert main(["--plans", str(plans), "--organization", PRIVATE, "--plan-id", "operator-plan",
                 "--period-anchor", ANCHOR]) == 0
    output = capsys.readouterr().out
    report = json.loads(output)
    assert report["mode"] == "plan" and report["files_written"] == 0
    assert not report["production_ready"] and not report["identity_provisioned"] and not report["payment_connected"]
    assert all(value not in output for value in (PRIVATE, "123.45", str(plans), "operator-plan"))
    assert {path.name: path.read_bytes() for path in plans.parent.iterdir()} == before


def test_explicit_bundle_contains_valid_exact_plans_and_single_subscription(plans: Path, tmp_path: Path) -> None:
    original = plans.read_bytes()
    prepared = prepare_onboarding(plans, "customer-a", "operator-plan", ANCHOR,
                                  discount_percent="12.5", interval="annual", now=NOW)
    output = tmp_path / "customer-bundle"
    receipt = publish_onboarding(prepared, output)
    assert plans.read_bytes() == original == (output / "plans.json").read_bytes()
    copied_plans = load_plans(output / "plans.json")
    subscriptions = load_subscriptions(output / "subscriptions.json", copied_plans)
    assert len(subscriptions) == 1 and subscriptions[0].organization_id == "customer-a"
    assert str(subscriptions[0].discount_percent) == "12.5" and subscriptions[0].interval.value == "annual"
    assert receipt["mode"] == "published" and receipt["files_written"] == 4
    assert json.loads((output / "receipt.json").read_text()) == receipt
    assert not receipt["production_configuration_changed"] and not receipt["future_activation"]
    assert "preserving every existing organization" in (output / "NEXT_STEPS.md").read_text()
    if os.name == "posix":
        assert stat.S_IMODE(output.stat().st_mode) == 0o700
        assert all(stat.S_IMODE(path.stat().st_mode) == 0o600 for path in output.iterdir())


@pytest.mark.parametrize("organization", ["../customer", "bad/org", "", "a" * 65, "line\nfeed"])
def test_invalid_organization_is_refused_before_any_output(plans: Path, organization: str) -> None:
    with pytest.raises(OnboardingError, match="organization-invalid"):
        prepare_onboarding(plans, organization, "operator-plan", ANCHOR)


@pytest.mark.parametrize("anchor", ["2026-12-29T00:00:00+00:00", "2026-12-01T00:00:00", "not-a-timestamp"])
def test_invalid_anchor_is_rejected(plans: Path, anchor: str) -> None:
    with pytest.raises(OnboardingError):
        prepare_onboarding(plans, "customer", "operator-plan", anchor)


@pytest.mark.parametrize("discount", ["NaN", "Infinity", "-1", "101", "invalid"])
def test_invalid_discounts_are_rejected(plans: Path, discount: str) -> None:
    with pytest.raises(OnboardingError):
        prepare_onboarding(plans, "customer", "operator-plan", ANCHOR, discount_percent=discount)


def test_unknown_plan_and_future_activation_are_explicit(plans: Path) -> None:
    with pytest.raises(OnboardingError, match="plan-not-found"):
        prepare_onboarding(plans, "customer", "not-configured", ANCHOR)
    prepared = prepare_onboarding(plans, "customer", "operator-plan", "2027-01-01T00:00:00Z", now=NOW)
    assert prepared.receipt()["future_activation"]


@pytest.mark.parametrize("existing", ["directory", "file"])
def test_existing_destination_is_preserved(plans: Path, tmp_path: Path, existing: str) -> None:
    output = tmp_path / "existing"
    if existing == "directory":
        output.mkdir()
    else:
        output.write_text("retain")
    prepared = prepare_onboarding(plans, "customer", "operator-plan", ANCHOR)
    with pytest.raises(OnboardingError, match="output-directory-unavailable"):
        publish_onboarding(prepared, output)
    assert output.is_dir() if existing == "directory" else output.read_text() == "retain"


def test_partial_generation_never_publishes_and_cleans_only_owned_temp(
    plans: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    output = tmp_path / "new-bundle"
    prepared = prepare_onboarding(plans, "customer", "operator-plan", ANCHOR)
    previous = plans.read_bytes()
    write = module._new_file

    def broken(path: Path, content: bytes) -> None:
        if path.name == "subscriptions.json":
            raise OSError("PRIVATE-ERROR")
        write(path, content)

    monkeypatch.setattr(module, "_new_file", broken)
    with pytest.raises(OnboardingError, match="publication-failed"):
        publish_onboarding(prepared, output)
    assert not output.exists() and list(tmp_path.iterdir()) == [plans]
    assert plans.read_bytes() == previous


def test_concurrent_existing_directory_is_never_overwritten(
    plans: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    output = tmp_path / "competing"
    prepared = prepare_onboarding(plans, "customer", "operator-plan", ANCHOR)
    rename = module._rename_new

    def competing(source: Path, target: Path) -> None:
        target.mkdir()
        rename(source, target)

    monkeypatch.setattr(module, "_rename_new", competing)
    with pytest.raises(OnboardingError, match="publication-failed"):
        publish_onboarding(prepared, output)
    assert output.is_dir() and list(output.iterdir()) == []
    assert not list(tmp_path.glob(".art-onboarding-*"))


def test_output_symlink_is_refused_without_writing_target(plans: Path, tmp_path: Path) -> None:
    destination = tmp_path / "original"
    destination.mkdir()
    link = tmp_path / "alias"
    try:
        link.symlink_to(destination, target_is_directory=True)
    except OSError:
        pytest.skip("Symlink creation requires platform privileges")
    prepared = prepare_onboarding(plans, "customer", "operator-plan", ANCHOR)
    with pytest.raises(OnboardingError, match="output-directory-invalid"):
        publish_onboarding(prepared, link / "new-bundle")
    assert list(destination.iterdir()) == []


def test_cli_failure_does_not_echo_supplied_values(plans: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--plans", str(plans), "--organization", PRIVATE + "/bad", "--plan-id", "operator-plan",
                 "--period-anchor", ANCHOR]) == 2
    output = capsys.readouterr().out
    assert PRIVATE not in output and str(plans) not in output
