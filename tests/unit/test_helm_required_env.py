"""The deployment manifests must set every variable the production composition requires.

A missing variable makes the API refuse to start (ConfigurationError), so the pod would crash-loop.
`helm lint` and `helm template` cannot catch that: they only check that the chart renders. This
test compares the variables the application requires with what the chart and compose file set.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml  # type: ignore[import-untyped, unused-ignore]

REPO = Path(__file__).resolve().parents[2]


def _required_variables() -> set[str]:
    required: set[str] = set()
    for relative in ("src/art_sim/platform/production_config.py", "src/art_sim/api/compose.py"):
        text = (REPO / relative).read_text(encoding="utf-8")
        required |= set(re.findall(r'_required(?:_int|_env)?\(\s*"(ART_[A-Z0-9_]+)"', text))
    # Enforced as "must be true" by ProductionDependencySettings even though it has a default.
    required.add("ART_TLS_TERMINATED_UPSTREAM")
    return required


def test_the_scan_actually_finds_the_required_variables() -> None:
    required = _required_variables()
    assert len(required) >= 18  # guards against the regular expressions silently matching nothing
    assert {"ART_TRUSTED_PROXY_HOPS", "ART_BROKER_ENDPOINT", "ART_AUDIT_RETENTION_DAYS"} <= required


def test_helm_chart_sets_every_required_variable() -> None:
    values = yaml.safe_load((REPO / "deploy/helm/art-sim/values.yaml").read_text(encoding="utf-8"))
    deployment = (REPO / "deploy/helm/art-sim/templates/deployment.yaml").read_text(encoding="utf-8")
    provided = set(values["config"]) | set(re.findall(r"- name: (ART_[A-Z0-9_]+)", deployment))
    assert sorted(_required_variables() - provided) == []


def test_compose_production_stack_sets_every_required_variable() -> None:
    compose = yaml.safe_load((REPO / "docker-compose.prod.yml").read_text(encoding="utf-8"))
    provided = set(compose["services"]["api"]["environment"])
    assert sorted(_required_variables() - provided) == []


def test_chart_defaults_keep_the_security_posture() -> None:
    config = yaml.safe_load((REPO / "deploy/helm/art-sim/values.yaml").read_text(encoding="utf-8"))["config"]
    assert config["ART_ENV"] == "production" and config["ART_AUTH_MODE"] == "oidc"
    assert config["ART_TLS_TERMINATED_UPSTREAM"] == "true"
    assert int(config["ART_TRUSTED_PROXY_HOPS"]) >= 1
    assert config["ART_RATE_LIMIT_ENABLED"] == "true" and config["ART_HSTS_ENABLED"] == "true"
    assert config["ART_RATE_LIMIT_ENDPOINT"].startswith("rediss://")  # TLS to Redis by default
    assert config["ART_BROKER_ENDPOINT"].startswith("rediss://")


def test_serviceaccount_is_created_before_the_pre_install_migration_job() -> None:
    """Normal resources are created after pre-install hooks, so the Job's account must be a hook too."""
    templates = REPO / "deploy/helm/art-sim/templates"
    account = (templates / "serviceaccount.yaml").read_text(encoding="utf-8")
    job = (templates / "migration-job.yaml").read_text(encoding="utf-8")

    def hook(text: str) -> tuple[str, int]:
        events = re.search(r'"helm.sh/hook": (\S+)', text)
        weight = re.search(r'"helm.sh/hook-weight": "(-?\d+)"', text)
        assert events and weight
        return events.group(1), int(weight.group(1))

    (account_events, account_weight), (job_events, job_weight) = hook(account), hook(job)
    assert set(job_events.split(",")) <= set(account_events.split(","))
    assert account_weight < job_weight
    assert "hook-delete-policy" not in account  # Helm's default (before-hook-creation) keeps upgrades idempotent


def test_audit_log_is_persistent_by_default_and_providers_match_the_composition() -> None:
    chart = REPO / "deploy/helm/art-sim"
    values = yaml.safe_load((chart / "values.yaml").read_text(encoding="utf-8"))
    assert values["audit"]["persistence"]["enabled"] is True
    assert values["config"]["ART_SECRET_PROVIDER"] == "mounted"
    assert values["config"]["ART_AUDIT_PROVIDER"] == "jsonl_file"
    compose = yaml.safe_load((REPO / "docker-compose.prod.yml").read_text(encoding="utf-8"))
    env = compose["services"]["api"]["environment"]
    assert (env["ART_SECRET_PROVIDER"], env["ART_AUDIT_PROVIDER"]) == ("mounted", "jsonl_file")
    # The audit file must not live on tmpfs/emptyDir-only storage.
    assert not any(entry.startswith("/app/var") for entry in compose["services"]["api"]["tmpfs"])
    assert "persistentVolumeClaim" in (chart / "templates/deployment.yaml").read_text(encoding="utf-8")


@pytest.mark.parametrize("name", ["ART_AUDIT_RETENTION_DAYS", "ART_SIMULATION_RETENTION_DAYS"])
def test_retention_windows_are_positive_integers(name: str) -> None:
    config = yaml.safe_load((REPO / "deploy/helm/art-sim/values.yaml").read_text(encoding="utf-8"))["config"]
    assert int(config[name]) > 0


def test_secret_provider_factory_builds_each_supported_provider_and_refuses_the_rest(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from art_sim.adapters.secret_provider_factory import secret_provider_from_environment
    from art_sim.domain.exceptions import ConfigurationError

    monkeypatch.setenv("ART_SECRETS_DIR", str(tmp_path))
    assert type(secret_provider_from_environment("mounted")).__name__ == "MountedSecretsProvider"
    monkeypatch.delenv("AWS_REGION", raising=False)
    monkeypatch.delenv("AWS_DEFAULT_REGION", raising=False)
    with pytest.raises(ConfigurationError, match="AWS_REGION"):
        secret_provider_from_environment("aws_secrets_manager")
    monkeypatch.delenv("VAULT_ADDR", raising=False)
    with pytest.raises(ConfigurationError, match="VAULT_ADDR"):
        secret_provider_from_environment("hashicorp_vault")
    for unsupported in ("gcp_secret_manager", "azure_key_vault", "plaintext"):
        with pytest.raises(ConfigurationError, match="Unsupported"):
            secret_provider_from_environment(unsupported)


@pytest.mark.skipif(shutil.which("helm") is None, reason="helm is not installed")
def test_migration_job_requires_the_owner_dsn_secret_name() -> None:
    chart = str(REPO / "deploy/helm/art-sim")
    base = ["helm", "template", "rel", chart, "--set", "image.tag=test"]
    assert subprocess.run(base, capture_output=True, text=True, check=False).returncode == 0
    refused = subprocess.run(
        [*base, "--set", "secrets.databaseMigrationDsnSecretName="], capture_output=True, text=True, check=False
    )
    assert refused.returncode != 0
    assert "databaseMigrationDsnSecretName is required" in refused.stderr
    disabled = subprocess.run(
        [*base, "--set", "secrets.databaseMigrationDsnSecretName=", "--set", "migrations.enabled=false"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert disabled.returncode == 0


def test_migration_job_template_copies_the_secret_provider_settings() -> None:
    """The Job has no envFrom; without these the aws/vault secret providers raise and pre-install aborts."""
    job = (REPO / "deploy/helm/art-sim/templates/migration-job.yaml").read_text(encoding="utf-8")
    for name in ("AWS_REGION", "AWS_DEFAULT_REGION", "VAULT_ADDR", "VAULT_KV_MOUNT"):
        assert f'"{name}"' in job


@pytest.mark.skipif(shutil.which("helm") is None, reason="helm is not installed")
def test_migration_job_env_carries_the_secret_provider_settings_only_when_configured() -> None:
    chart = str(REPO / "deploy/helm/art-sim")
    base = ["helm", "template", "rel", chart, "--set", "image.tag=test"]

    def job_env(*extra: str) -> dict[str, str]:
        out = subprocess.run([*base, *extra], capture_output=True, text=True, check=True).stdout
        job = next(d for d in yaml.safe_load_all(out) if d and d["kind"] == "Job")
        return {e["name"]: e.get("value") for e in job["spec"]["template"]["spec"]["containers"][0]["env"]}

    configured = job_env(
        "--set", "config.ART_SECRET_PROVIDER=hashicorp_vault", "--set", "config.AWS_REGION=eu-west-1",
        "--set", "config.AWS_DEFAULT_REGION=eu-west-1", "--set", "config.VAULT_ADDR=https://vault.example",
        "--set", "config.VAULT_KV_MOUNT=kv",
    )
    assert configured["ART_SECRET_PROVIDER"] == "hashicorp_vault"
    assert configured["AWS_REGION"] == configured["AWS_DEFAULT_REGION"] == "eu-west-1"
    assert (configured["VAULT_ADDR"], configured["VAULT_KV_MOUNT"]) == ("https://vault.example", "kv")
    default = job_env()
    assert not {"AWS_REGION", "AWS_DEFAULT_REGION", "VAULT_ADDR", "VAULT_KV_MOUNT"} & set(default)
