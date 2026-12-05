"""Offline tests of the local pilot's composition, ownership, failure and receipt boundary."""
from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest

from art_sim.pilot import rehearsal as module
from art_sim.pilot.fixtures import PilotCredentials
from art_sim.pilot.journey import PilotCheckError
from art_sim.pilot.rehearsal import LABEL, PilotRehearsal, compose_configuration, publish_report

REPO = Path(__file__).resolve().parents[2]


@pytest.fixture
def root(tmp_path: Path) -> Path:
    destination = tmp_path / "checkout"
    (destination / "deploy/dev-idp").mkdir(parents=True)
    shutil.copyfile(REPO / "docker-compose.prod.yml", destination / "docker-compose.prod.yml")
    shutil.copyfile(REPO / "deploy/dev-idp/realm-art.json", destination / "deploy/dev-idp/realm-art.json")
    return destination


def fixture_runner(root: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[PilotRehearsal, list[list[str]]]:
    runner = PilotRehearsal(root=root)
    calls: list[list[str]] = []

    def command(arguments: list[str], *, timeout: int = 30, capture: bool = False) -> str:
        calls.append(arguments)
        if arguments[:3] == ["docker", "context", "inspect"]:
            return json.dumps("unix:///var/run/docker.sock")
        if arguments[:2] == ["docker", "info"]:
            return "28.0.0"
        if arguments[0] == "openssl":
            (runner.work / "certs/key.pem").write_text("disposable fixture key", encoding="utf-8")
            (runner.work / "certs/cert.pem").write_text("disposable fixture certificate", encoding="utf-8")
        if "port" in arguments:
            service = arguments[-2]
            return {"api": "127.0.0.1:49101", "api-peer": "127.0.0.1:49102", "keycloak": "127.0.0.1:49103"}[service]
        return ""

    monkeypatch.setattr(runner, "_command", command)
    monkeypatch.setattr(runner, "_ready", AsyncMock())
    return runner, calls


class SuccessfulJourney:
    def __init__(self, api: str, peer: str, idp: str, ca: Path, credentials: PilotCredentials, work: Path) -> None:
        assert api == "http://127.0.0.1:49101" and peer == "http://127.0.0.1:49102"
        assert idp == "https://127.0.0.1:49103" and ca.is_file() and work.is_dir()
        self.checks: list[dict[str, object]] = [{"check": "offline-contract-test", "status": "passed"}]

    async def run(self) -> dict[str, object]:
        return {"format": "art-pilot-acceptance-v1", "status": "passed", "scope": "isolated-compose-production-rehearsal", "customer_production_ready": False, "checks": self.checks}


def test_compose_retains_production_controls_and_separates_owner_from_application(root: Path, tmp_path: Path) -> None:
    credentials = PilotCredentials.fresh()
    config = compose_configuration(root, tmp_path / "private", credentials, "a" * 32)
    services = config["services"]
    assert "intel-fetch" not in services
    for name in ("api", "api-peer", "worker"):
        service = services[name]
        binds = [mount for mount in service["volumes"] if isinstance(mount, dict)]
        assert any(Path(mount["source"]).parts[-2:] == ("secrets", "app") for mount in binds)
        assert not any(Path(mount["source"]).parts[-2:] == ("secrets", "owner") for mount in binds)
        assert service["image"] == "art-sim-pilot:" + "a" * 32
        assert service["read_only"] is True and service["cap_drop"] == ["ALL"]
        assert service["environment"]["ART_MFA_REQUIRED_FOR_SENSITIVE_ACTIONS"] == "true"
        assert service["environment"]["ART_OIDC_MFA_VALUES"] == "otp"
    assert len(services["migrate"]["volumes"]) == 1
    assert Path(services["migrate"]["volumes"][0]["source"]).parts[-2:] == ("secrets", "owner")
    assert services["api"]["environment"]["ART_AUDIT_PATH"] != services["api-peer"]["environment"]["ART_AUDIT_PATH"]
    assert services["postgres"]["environment"]["POSTGRES_PASSWORD"] == credentials.owner_password
    assert services["db-roles"]["environment"]["PGPASSWORD"] == credentials.owner_password
    assert f"app_password={credentials.app_password}" in services["db-roles"]["entrypoint"]
    assert services["api"]["build"]["context"] == str(root)


def test_every_created_resource_is_labelled_and_only_loopback_ephemeral_ports_are_published(root: Path, tmp_path: Path) -> None:
    config = compose_configuration(root, tmp_path, PilotCredentials.fresh(), "b" * 32)
    for service in config["services"].values():
        assert service["labels"][LABEL] == "b" * 32
        assert "container_name" not in service
        assert all(binding in {"127.0.0.1::8080", "127.0.0.1::8443"} for binding in service.get("ports", []))
    assert all(volume["labels"][LABEL] == "b" * 32 for volume in config["volumes"].values())
    assert config["networks"]["default"]["labels"][LABEL] == "b" * 32


def test_fresh_runs_do_not_share_identifiers_or_credentials(root: Path) -> None:
    first, second = PilotRehearsal(root=root), PilotRehearsal(root=root)
    assert first.run_id != second.run_id and first.project != second.project and first.work != second.work
    assert first.credentials != second.credentials


async def test_success_uses_real_journey_contract_preflight_and_removes_only_owned_work(root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runner, calls = fixture_runner(root, monkeypatch)
    monkeypatch.setattr(module, "PilotJourney", SuccessfulJourney)
    report = await runner.run()
    assert report["status"] == "passed" and report["customer_production_ready"] is False
    assert report["resources_cleaned"] is True and report["private_work_removed"] is True
    assert not runner.work.exists()
    assert any("--check-files" in call and "api" in call for call in calls)
    assert any("up" in call and "--build" in call and "api-peer" in call for call in calls)
    for call in calls:
        if "ls" in call or call[1:3] == ["ps", "-aq"]:
            assert f"label=com.docker.compose.project={runner.project}" in call
            if runner.started and any(LABEL in item for item in call):
                assert f"label={LABEL}={runner.run_id}" in call
    assert not any("down" in call or "--remove-orphans" in call for call in calls)


async def test_external_database_compatibility_flag_is_refused_before_any_action(root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runner, calls = fixture_runner(root, monkeypatch)
    monkeypatch.setenv("ART_REHEARSAL_EXTERNAL_DSN_FILE", "PRIVATE-REMOTE-CREDENTIAL")
    report = await runner.run()
    assert report["failure_stage"] == "external-database-refused" and not calls
    assert not runner.work.exists() and "PRIVATE-REMOTE-CREDENTIAL" not in json.dumps(report)


@pytest.mark.parametrize("endpoint", ["tcp://localhost:2376", "ssh://private-host"])
async def test_remote_docker_endpoint_is_rejected_before_compose_or_credentials(root: Path, monkeypatch: pytest.MonkeyPatch, endpoint: str) -> None:
    runner, calls = fixture_runner(root, monkeypatch)
    monkeypatch.setenv("DOCKER_HOST", endpoint)
    report = await runner.run()
    assert report["failure_stage"] == "local-docker" and calls == []
    assert report["private_work_removed"] is True
    assert endpoint not in json.dumps(report)


async def test_partial_start_failure_still_cleans_only_immutable_ids_owned_by_this_nonce(root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runner, calls = fixture_runner(root, monkeypatch)
    original = runner._command

    def command(arguments: list[str], *, timeout: int = 30, capture: bool = False) -> str:
        if "up" in arguments:
            calls.append(arguments)
            raise RuntimeError("PRIVATE-PROCESS-OUTPUT")
        if f"label={LABEL}={runner.run_id}" in arguments:
            calls.append(arguments)
            if arguments[1:3] == ["ps", "-aq"]:
                return "a" * 64
            if arguments[1:3] == ["network", "ls"]:
                return "b" * 64
            if arguments[1:3] == ["volume", "ls"]:
                return runner.project + "_pg-data"
            if arguments[1:3] == ["image", "ls"]:
                return "c" * 12
        return original(arguments, timeout=timeout, capture=capture)

    monkeypatch.setattr(runner, "_command", command)
    report = await runner.run()
    assert report["failure_stage"] == "production-compose-start" and report["resources_cleaned"] is True
    deletions = [call for call in calls if "rm" in call]
    assert deletions == [["docker", "rm", "-f", "a" * 64], ["docker", "network", "rm", "b" * 64], ["docker", "volume", "rm", runner.project + "_pg-data"], ["docker", "image", "rm", "c" * 12]]
    assert "PRIVATE-PROCESS-OUTPUT" not in json.dumps(report)


async def test_unknown_journey_exception_and_invalid_check_id_cannot_leak_credentials(root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runner, _ = fixture_runner(root, monkeypatch)

    class FailingJourney(SuccessfulJourney):
        async def run(self) -> dict[str, object]:
            raise PilotCheckError("PRIVATE-FACTOR-TOKEN")

    monkeypatch.setattr(module, "PilotJourney", FailingJourney)
    report = await runner.run()
    assert report["status"] == "failed" and report["failed_check"] == "pilot-contract"
    assert "PRIVATE-FACTOR-TOKEN" not in json.dumps(report)
    assert report["resources_cleaned"] is True


def test_worker_diagnostics_publish_only_fixed_counters(root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runner = PilotRehearsal(root=root)
    logs = (
        "INFO:art_sim.worker.serve:Job settled: waiting_approval\n"
        "INFO:art_sim.worker.serve:Job settled: not_claimed\n"
        "WARNING:art_sim.worker.serve:Job failed (DependencyUnavailableError) on delivery 1\n"
        "WARNING:art_sim.worker.serve:Job failed (DependencyUnavailableError) on delivery 2; dependency_category=permission\n"
        "PRIVATE-TOKEN postgresql://private:password@customer.example\n"
        "Job failed (PRIVATE-FACTOR) on delivery 2"
    )
    calls: list[tuple[str, ...]] = []

    def compose(*arguments: str, **kwargs: object) -> str:
        calls.append(arguments)
        return logs

    monkeypatch.setattr(runner, "_compose", compose)
    signals = runner.worker_signals()
    assert signals["waiting-approval"] == signals["not-claimed"] == signals["database-permission"] == 1
    assert signals["dependency-unavailable"] == 2
    assert signals["succeeded"] == 0
    assert calls == [("logs", "--no-color", "--no-log-prefix", "--tail", "200", "worker")]
    assert "PRIVATE" not in json.dumps(signals) and "customer" not in json.dumps(signals)


def test_worker_diagnostic_failure_is_redacted(root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runner = PilotRehearsal(root=root)

    def compose(*arguments: str, **kwargs: object) -> str:
        raise OSError("PRIVATE-TOKEN")

    monkeypatch.setattr(runner, "_compose", compose)
    assert runner.worker_signals() == {"diagnostics-unavailable": 1}


async def test_cleanup_failure_keeps_private_work_and_refuses_success(root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runner, _ = fixture_runner(root, monkeypatch)
    monkeypatch.setattr(module, "PilotJourney", SuccessfulJourney)
    monkeypatch.setattr(runner, "cleanup_resources", lambda: False)
    report = await runner.run()
    assert report["status"] == "failed" and report["cleanup_required"] is True and runner.work.is_dir()
    assert report["retained_private_work"] == "var/" + runner.work.name


async def test_keep_only_retains_this_generated_project_and_does_not_publish_secrets(root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runner, calls = fixture_runner(root, monkeypatch)
    runner.keep = True
    monkeypatch.setattr(module, "PilotJourney", SuccessfulJourney)
    report = await runner.run()
    assert report["status"] == "passed" and runner.work.is_dir()
    assert report["resources_cleaned"] is False and report["retained_private_work"] == "var/" + runner.work.name
    assert not any("rm" in call for call in calls)
    text = json.dumps(report)
    assert all(value not in text for value in (runner.credentials.operator, runner.credentials.viewer, runner.credentials.owner_password, runner.credentials.app_password, runner.credentials.otp_seed))


@pytest.mark.parametrize("binding", ["0.0.0.0:50000", "127.0.0.1:70000", "127.0.0.1:1\n127.0.0.1:2", "127.0.0.1:0"])
def test_docker_port_output_never_widens_loopback_scope(root: Path, monkeypatch: pytest.MonkeyPatch, binding: str) -> None:
    runner = PilotRehearsal(root=root)
    monkeypatch.setattr(runner, "_compose", lambda *args, **kwargs: binding)
    with pytest.raises(module.RehearsalError, match="loopback-port-binding"):
        runner._origin("api", 8080)


def test_recursive_cleanup_requires_the_original_marker_and_contained_resolved_target(root: Path, tmp_path: Path) -> None:
    runner = PilotRehearsal(root=root)
    outside = tmp_path / "other-project"
    outside.mkdir()
    (outside / "owner.json").write_text(json.dumps({"run_id": runner.run_id}), encoding="utf-8")
    runner.work = outside
    assert runner.cleanup_work() is False and outside.is_dir()
    runner.work = root / "var" / ("pilot-run-" + runner.run_id)
    runner.work.mkdir(parents=True)
    (runner.work / "owner.json").write_text(json.dumps({"run_id": "foreign"}), encoding="utf-8")
    assert runner.cleanup_work() is False and runner.work.is_dir()


def test_receipt_publication_is_private_and_never_overwrites_existing_file(tmp_path: Path) -> None:
    target = tmp_path / "receipt.json"
    publish_report(target, {"status": "passed"})
    assert json.loads(target.read_text()) == {"status": "passed"}
    if os.name == "posix":
        assert target.stat().st_mode & 0o777 == 0o600
    with pytest.raises(FileExistsError):
        publish_report(target, {"status": "different"})
    assert json.loads(target.read_text()) == {"status": "passed"}
    assert list(tmp_path.glob(".pilot-report-*")) == []


def test_main_rejects_existing_report_before_start_and_does_not_echo_bad_arguments(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    target = tmp_path / "receipt.json"
    target.write_text("original", encoding="utf-8")
    run = AsyncMock()
    fake: Any = type("Unstarted", (), {"run_id": "a" * 32, "run": run})()
    monkeypatch.setattr(module, "PilotRehearsal", lambda **kwargs: fake)
    assert module.main(["--output", str(target)]) == 2
    run.assert_not_awaited()
    assert target.read_text() == "original"
    with pytest.raises(SystemExit):
        module.main(["--remote-dsn", "PRIVATE-DSN"])
    captured = capsys.readouterr()
    assert "PRIVATE-DSN" not in captured.out + captured.err
