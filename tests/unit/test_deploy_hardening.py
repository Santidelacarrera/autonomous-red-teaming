"""Deployment hardening: secret scoping, console image privileges, audit volume, probes, ingress, CI pins.

Chart renders need `helm` (skipped when it is not installed); everything else is static.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml  # type: ignore[import-untyped, unused-ignore]

REPO = Path(__file__).resolve().parents[2]
CHART = REPO / "deploy/helm/art-sim"
OWNER_DSN = "ART_DATABASE_MIGRATION_DSN"
needs_helm = pytest.mark.skipif(shutil.which("helm") is None, reason="helm is not installed")
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")


def _text(relative: str) -> str:
    return (REPO / relative).read_text(encoding="utf-8")


def _yaml(relative: str) -> Any:
    return yaml.safe_load(_text(relative))


def _helm(*extra: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["helm", "template", "rel", str(CHART), "--set", "image.tag=test", "--set", "billing.enabled=false", *extra],
        check=check, capture_output=True, text=True,
    )


def _render(*extra: str) -> list[dict[str, Any]]:
    return [d for d in yaml.safe_load_all(_helm(*extra).stdout) if d]


def _pod_specs(docs: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    specs: dict[str, dict[str, Any]] = {}
    for d in docs:
        name = d["metadata"]["name"]
        if d["kind"] == "Deployment":
            specs[name] = d["spec"]["template"]["spec"]
        elif d["kind"] == "CronJob":
            specs[name] = d["spec"]["jobTemplate"]["spec"]["template"]["spec"]
        elif d["kind"] == "Job":
            specs[name] = d["spec"]["template"]["spec"]
    return specs


def _secret_volume(spec: dict[str, Any]) -> dict[str, Any]:
    return next(v["secret"] for v in spec["volumes"] if v["name"] == "secrets")


# --- 1. the schema-owner DSN is for the migration Job only ------------------------------------


@needs_helm
def test_only_the_migration_job_can_read_the_schema_owner_dsn() -> None:
    specs = _pod_specs(_render("--set", "retention.enabled=true"))
    expected = {
        "rel-art-sim": {"ART_SIM_APPROVAL_SECRET", "ART_DATABASE_DSN", "ART_BROKER_CREDENTIAL"},
        "rel-art-sim-worker": {"ART_SIM_APPROVAL_SECRET", "ART_DATABASE_DSN", "ART_BROKER_CREDENTIAL"},
        "rel-art-sim-retention": {"ART_DATABASE_DSN", "ART_BROKER_CREDENTIAL"},
    }
    for name, keys in expected.items():
        secret = _secret_volume(specs[name])
        assert {i["key"] for i in secret["items"]} == keys, name
        assert all(i["key"] == i["path"] for i in secret["items"])  # the file names the app resolves
        assert OWNER_DSN not in str(secret)
    migrate = next(spec for name, spec in specs.items() if "-migrate-" in name)
    assert _secret_volume(migrate)["items"] == [{"key": OWNER_DSN, "path": OWNER_DSN}]  # the owner DSN alone


@needs_helm
def test_secret_projection_follows_renamed_secret_files() -> None:
    specs = _pod_specs(_render("--set", "secrets.databaseDsnSecretName=APP_DSN", "--set", "secrets.approvalSecretName=APP_HMAC"))
    keys = {i["key"] for i in _secret_volume(specs["rel-art-sim"])["items"]}
    assert {"APP_DSN", "APP_HMAC"} <= keys and "ART_DATABASE_DSN" not in keys


def test_compose_api_and_worker_never_mount_the_owner_dsn() -> None:
    services = _yaml("docker-compose.prod.yml")["services"]
    for name in ("api", "worker"):
        assert "./deploy/secrets/app:/run/secrets:ro" in services[name]["volumes"], name
        assert not any(v.split(":")[0].rstrip("/") == "./deploy/secrets" for v in services[name]["volumes"]), name
    assert services["migrate"]["volumes"] == ["./deploy/secrets/owner:/run/secrets:ro"]
    header = _text("docker-compose.prod.yml").split("services:")[0]
    assert f"deploy/secrets/owner/{OWNER_DSN}" in header and f"deploy/secrets/app/{OWNER_DSN}" not in header


# --- 2. the console image runs under the pod's security context --------------------------------


def test_console_image_runs_non_root_without_the_caddy_file_capability() -> None:
    dockerfile = _text("Dockerfile.console")
    runtime = dockerfile.split("AS runtime")[1]
    assert "setcap -r /usr/bin/caddy" in runtime
    assert re.search(r"^USER 10001(:10001)?$", runtime, flags=re.MULTILINE)
    assert "chown -R 10001:10001 /config /data" in runtime  # the base image leaves caddy's dirs root-owned


def test_compose_edge_is_non_root_and_binds_low_ports_through_a_sysctl_not_a_capability() -> None:
    edge = _yaml("deploy/edge/docker-compose.edge.yml")["services"]["edge"]
    assert edge["user"] == "10001:10001" and edge["cap_drop"] == ["ALL"] and "cap_add" not in edge
    assert edge["sysctls"] == {"net.ipv4.ip_unprivileged_port_start": 0}
    assert any("uid=10001" in t for t in edge["tmpfs"])


def test_ci_scans_and_smoke_runs_the_console_image() -> None:
    steps = _yaml(".github/workflows/ci.yml")["jobs"]["container"]["steps"]
    smoke = next(s["run"] for s in steps if s.get("name", "").startswith("Console image smoke"))
    for flag in ("--user 10001", "--cap-drop ALL", "no-new-privileges", "--read-only", "--tmpfs /config", "--tmpfs /data"):
        assert flag in smoke
    assert "Caddyfile.static" in smoke and "18080" in smoke and '"$code" = "200"' in smoke
    scans = {s["id"]: s["with"] for s in steps if "anchore/scan-action" in s.get("uses", "")}
    assert scans["scan-console"]["image"].startswith("art-sim-console:")
    assert {k: v for k, v in scans["scan-console"].items() if k != "image"} == {k: v for k, v in scans["scan"].items() if k != "image"}
    names = [s.get("name", "") for s in steps]
    assert names.index("Console image smoke (non-root, no capabilities, read-only filesystem, as in the pod)") > names.index(
        "Build the console image (smoke; deployments build it with real VITE_OIDC_* values)"
    )


# --- 3. the audit claim is shared by API, worker and retention ---------------------------------


@needs_helm
def test_chart_refuses_a_read_write_once_audit_claim_while_worker_or_retention_run() -> None:
    rwo = ("--set", "audit.persistence.accessModes={ReadWriteOnce}")
    refused = _helm(*rwo, check=False)
    assert refused.returncode != 0 and "ReadWriteOnce" in refused.stderr and "Multi-Attach" in refused.stderr
    retention_only = _helm(*rwo, "--set", "worker.enabled=false", "--set", "retention.enabled=true", check=False)
    assert retention_only.returncode != 0 and "Multi-Attach" in retention_only.stderr
    single_writer = _render(*rwo, "--set", "worker.enabled=false")
    pvc = next(d for d in single_writer if d["kind"] == "PersistentVolumeClaim")
    assert pvc["spec"]["accessModes"] == ["ReadWriteOnce"]
    default = next(d for d in _render() if d["kind"] == "PersistentVolumeClaim")
    assert default["spec"]["accessModes"] == ["ReadWriteMany"]


def test_go_live_checklist_documents_the_audit_claim_and_the_token_lifetime() -> None:
    checklist = _text("docs/go-live-checklist.md")
    audit = next(line for line in checklist.splitlines() if line.startswith("| Volumen de auditoría |"))
    assert "Multi-Attach" in audit and "worker" in audit and "retention" in audit
    assert "one replica / `existingClaim`" not in audit
    assert "ReadWriteMany" in audit and "ReadWriteOnce" in audit and "existingClaim" in audit
    token = next(line for line in checklist.splitlines() if line.startswith("| Tokens OIDC |"))
    assert "ART_OIDC_MAX_TOKEN_LIFETIME_SECONDS" in token and "3600" in token and "MFA" in token


# --- 4. readiness probe timeout must exceed the app's per-check timeout ------------------------


@needs_helm
def test_readiness_probe_timeout_exceeds_the_per_check_timeout() -> None:
    match = re.search(r"timeout_seconds: float = ([\d.]+)", _text("src/art_sim/platform/health.py"))
    assert match is not None
    check_timeout = float(match.group(1))
    api = _pod_specs(_render())["rel-art-sim"]["containers"][0]
    assert api["readinessProbe"]["timeoutSeconds"] > check_timeout
    assert api["readinessProbe"]["timeoutSeconds"] == 8


# --- 5. CI -------------------------------------------------------------------------------------


def test_ci_runs_the_unit_suite_on_the_runtime_python_too() -> None:
    jobs = _yaml(".github/workflows/ci.yml")["jobs"]
    dockerfile_python = re.search(r"^FROM python:(\d+\.\d+)", _text("Dockerfile"), flags=re.MULTILINE)
    assert dockerfile_python is not None
    job = jobs["unit-py313"]
    setup = next(s for s in job["steps"] if "setup-python" in s.get("uses", ""))
    assert setup["with"]["python-version"] == dockerfile_python.group(1) == "3.13"
    assert re.search(r"@[0-9a-f]{40} #", setup["uses"] + " #")  # pinned to a commit like every other action
    assert any("pytest tests/unit" in s.get("run", "") for s in job["steps"])
    assert jobs["validate"]["steps"][1]["with"]["python-version"] == "3.12"  # the full run stays on 3.12


def test_dr_drill_installs_only_from_the_lock() -> None:
    runs = [s.get("run", "") for s in _yaml(".github/workflows/dr-drill.yml")["jobs"]["drill"]["steps"]]
    assert not any("alembic" in r or "sqlalchemy" in r for r in runs)
    lock = _text("requirements.lock")
    assert re.search(r"^alembic==", lock, flags=re.MULTILINE) and re.search(r"^sqlalchemy==", lock, flags=re.MULTILINE)


def test_service_and_tool_images_are_pinned_by_digest() -> None:
    ci = _yaml(".github/workflows/ci.yml")
    for name, service in ci["jobs"]["validate"]["services"].items():
        assert DIGEST.search(service["image"]), name
    helm_step = next(s["run"] for s in ci["jobs"]["validate"]["steps"] if s.get("name", "").startswith("Helm chart lint"))
    assert re.search(r'alpine/helm:3\.16\.2@sha256:[0-9a-f]{64}"', helm_step)
    compose = _yaml("docker-compose.prod.yml")["services"]
    for name, service in compose.items():
        image = service["image"]
        if image != "art-sim:local":
            assert DIGEST.search(image), name


# --- 6. ingress ---------------------------------------------------------------------------------


@needs_helm
def test_ingress_without_the_console_routes_only_the_public_api_paths() -> None:
    ingress = next(d for d in _render("--set", "ingress.enabled=true") if d["kind"] == "Ingress")
    paths = ingress["spec"]["rules"][0]["http"]["paths"]
    assert {(p["path"], p["pathType"]) for p in paths} == {("/api", "Prefix"), ("/health", "Prefix")}
    assert all(p["backend"]["service"]["name"] == "rel-art-sim" for p in paths)  # /readiness is never routed


# --- 7. supply chain: build backend lock, third-party image digests, workflow token scope -------


def test_dockerfile_and_ci_build_the_wheel_from_the_hash_locked_build_requirements() -> None:
    lock = _text("requirements-build.lock")
    assert re.search(r"^hatchling==", lock, flags=re.MULTILINE) and "--hash=sha256:" in lock
    dockerfile = _text("Dockerfile")
    assert "--require-hashes -r requirements-build.lock" in dockerfile
    assert re.search(r"pip install .*--no-build-isolation \.", dockerfile)
    steps = [s.get("run", "") for s in _yaml(".github/workflows/ci.yml")["jobs"]["validate"]["steps"]]
    assert "python -m pip install --require-hashes -r requirements-build.lock" in steps
    assert any("pip wheel" in s and "--no-build-isolation" in s for s in steps)


def test_third_party_images_used_by_ci_and_drills_are_pinned_by_digest() -> None:
    for relative in ("deploy/dev-idp/docker-compose.yml", "deploy/dev-idp/docker-compose.rehearsal.yml"):
        for name, service in _yaml(relative)["services"].items():
            if "image" in service:
                assert DIGEST.search(service["image"]), (relative, name)
    for relative, variable in (
        ("scripts/backup_restore_drill.sh", r"PG_IMAGE="),
        ("tests/integration/test_vault_real.py", r"IMAGE = os\.getenv\(\"ART_VAULT_IMAGE\", "),
        ("tests/integration/test_otel_collector.py", r"IMAGE = os\.getenv\(\"ART_OTEL_IMAGE\", "),
    ):
        assert re.search(variable + r'"[^"@]+@sha256:[0-9a-f]{64}"', _text(relative)), relative


def test_every_run_migrations_call_in_shell_scripts_pins_the_owner_dsn() -> None:
    """run_migrations.py prefers ART_MIGRATION_DATABASE_DSN: an inherited prod value would migrate production."""
    calls = 0
    for script in sorted((REPO / "scripts").glob("*.sh")):
        for line in script.read_text(encoding="utf-8").splitlines():
            if "run_migrations.py" in line and not line.lstrip().startswith("#"):
                calls += 1
                assert "ART_MIGRATION_DATABASE_DSN=" in line, (script.name, line)
    assert calls >= 1


def test_npm_bump_workflow_does_not_expose_the_write_token_to_dependency_code() -> None:
    workflow = _yaml(".github/workflows/fix-npm-audit.yml")
    steps = workflow["jobs"]["bump"]["steps"]
    checkout = next(s for s in steps if s.get("uses", "").startswith("actions/checkout"))
    assert checkout["with"]["persist-credentials"] is False
    update = next(s for s in steps if "npm update" in s.get("run", ""))
    assert "npm update --ignore-scripts" in update["run"]
    assert "GH_TOKEN" not in update.get("env", {})
    push = next(s for s in steps if "git " in s.get("run", "") and " push " in s["run"])
    assert "GH_TOKEN" in push["env"] and "extraheader" in push["run"]


# --- 8. console image: every VITE_OIDC_* the bundle reads is a build arg ---------------------------


def test_every_oidc_variable_the_console_reads_is_a_build_arg_of_the_image_and_compose() -> None:
    read = set(re.findall(r"\b(VITE_OIDC_[A-Z_]+)\b", _text("frontend/src/auth/oidc.ts")))
    assert {"VITE_OIDC_ISSUER", "VITE_OIDC_AUDIENCE"} <= read  # the scan itself works
    dockerfile = _text("Dockerfile.console")
    build_args = _yaml("deploy/edge/docker-compose.edge.yml")["services"]["edge"]["build"]["args"]
    for name in sorted(read):
        assert re.search(rf"^ARG {name}=", dockerfile, flags=re.MULTILINE), name
        assert re.search(rf"\b{name}\b[^\n]*; do", dockerfile), name  # in the unset-if-empty loop
        assert name in build_args, name
