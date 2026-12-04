"""Tests for the mounted-directory external secret provider, including path-traversal defense."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from art_sim.adapters.mounted_secret_provider import (
    MAX_MOUNTED_SECRET_BYTES,
    MountedSecretsProvider,
)
from art_sim.domain.exceptions import ConfigurationError, DependencyUnavailableError
from art_sim.security.secrets import SecretProviderCapability

_MKFIFO = getattr(os, "mkfifo", None)


@pytest.fixture
def mount(tmp_path: Path) -> Path:
    (tmp_path / "ART_SIM_APPROVAL_SECRET").write_text("super-approval-secret\n", encoding="utf-8")
    (tmp_path / "ART_DATABASE_DSN").write_text("postgresql://u:p@h/db", encoding="utf-8")
    (tmp_path / "EMPTY").write_text("", encoding="utf-8")
    return tmp_path


def test_declares_external_capability(mount: Path) -> None:
    assert MountedSecretsProvider.deployment_capability is SecretProviderCapability.EXTERNAL
    MountedSecretsProvider(mount)


def test_missing_directory_is_configuration_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError):
        MountedSecretsProvider(tmp_path / "does-not-exist")


async def test_reads_and_caches_secret(mount: Path) -> None:
    provider = MountedSecretsProvider(mount)
    secret = await provider.get_secret("ART_SIM_APPROVAL_SECRET")
    assert secret.get_secret_value() == "super-approval-secret"
    # Second read is served from cache even if the file changes underneath.
    (mount / "ART_SIM_APPROVAL_SECRET").write_text("rotated", encoding="utf-8")
    assert (await provider.get_secret("ART_SIM_APPROVAL_SECRET")).get_secret_value() == "super-approval-secret"


async def test_reload_refreshes_cache(mount: Path) -> None:
    provider = MountedSecretsProvider(mount)
    await provider.get_secret("ART_SIM_APPROVAL_SECRET")
    (mount / "ART_SIM_APPROVAL_SECRET").write_text("rotated-value", encoding="utf-8")
    await provider.reload(("ART_SIM_APPROVAL_SECRET",))
    assert (await provider.get_secret("ART_SIM_APPROVAL_SECRET")).get_secret_value() == "rotated-value"


async def test_missing_secret_is_configuration_error(mount: Path) -> None:
    provider = MountedSecretsProvider(mount)
    with pytest.raises(ConfigurationError):
        await provider.get_secret("ABSENT_SECRET")


async def test_empty_secret_is_configuration_error(mount: Path) -> None:
    provider = MountedSecretsProvider(mount)
    with pytest.raises(ConfigurationError):
        await provider.get_secret("EMPTY")


@pytest.mark.parametrize(
    "name",
    ["../escape", "..", "a/b", "a\\b", "x", "with space", "../../etc/passwd"],
)
async def test_path_traversal_and_invalid_names_are_rejected(mount: Path, name: str) -> None:
    provider = MountedSecretsProvider(mount)
    with pytest.raises((DependencyUnavailableError, ConfigurationError)):
        await provider.get_secret(name)


async def test_secret_outside_mount_is_unreachable(tmp_path: Path) -> None:
    # A secret file placed OUTSIDE the mount must never be resolvable by name.
    (tmp_path / "outside").write_text("leak", encoding="utf-8")
    mount = tmp_path / "mount"
    mount.mkdir()
    provider = MountedSecretsProvider(mount)
    with pytest.raises((DependencyUnavailableError, ConfigurationError)):
        await provider.get_secret("outside")


async def test_health_check_and_close(mount: Path) -> None:
    provider = MountedSecretsProvider(mount)
    await provider.health_check()
    await provider.get_secret("ART_DATABASE_DSN")
    await provider.close()


def _symlink(link: Path, target: Path, *, directory: bool = False) -> None:
    try:
        link.symlink_to(target, target_is_directory=directory)
    except OSError:
        if os.name == "nt":
            pytest.skip("Windows account lacks symlink creation privilege")
        raise


async def test_kubernetes_projection_rotation_preserves_explicit_cache(tmp_path: Path) -> None:
    for generation, value in (("..generation1", "old-value"), ("..generation2", "new-value")):
        (tmp_path / generation).mkdir()
        (tmp_path / generation / "SECRET").write_text(value, encoding="utf-8")
    _symlink(tmp_path / "..data", Path("..generation1"), directory=True)
    _symlink(tmp_path / "SECRET", Path("..data/SECRET"))
    provider = MountedSecretsProvider(tmp_path)
    assert (await provider.get_secret("SECRET")).get_secret_value() == "old-value"
    _symlink(tmp_path / "..next", Path("..generation2"), directory=True)
    if os.name == "nt":
        # Windows cannot replace directory symlinks; atomic projected rotation is
        # exercised by this same test on the Linux deployment/CI platform.
        (tmp_path / "..data").unlink()
    os.replace(tmp_path / "..next", tmp_path / "..data")
    assert (await provider.get_secret("SECRET")).get_secret_value() == "old-value"
    await provider.reload(("SECRET",))
    assert (await provider.get_secret("SECRET")).get_secret_value() == "new-value"


async def test_external_symlink_is_rejected(tmp_path: Path) -> None:
    mount = tmp_path / "mount"
    mount.mkdir()
    outside = tmp_path / "outside"
    outside.write_text("must-never-leak", encoding="utf-8")
    _symlink(mount / "SECRET", outside)
    with pytest.raises(DependencyUnavailableError, match="invalid"):
        await MountedSecretsProvider(mount).get_secret("SECRET")


async def test_symlink_loop_is_rejected(tmp_path: Path) -> None:
    _symlink(tmp_path / "SECRET", Path("SECRET"))
    with pytest.raises(DependencyUnavailableError):
        await MountedSecretsProvider(tmp_path).get_secret("SECRET")


@pytest.mark.parametrize(
    "payload", [b"x" * (MAX_MOUNTED_SECRET_BYTES + 1), b"\xff"], ids=["too-large", "invalid-utf8"]
)
async def test_invalid_or_oversized_secret_fails_closed(tmp_path: Path, payload: bytes) -> None:
    (tmp_path / "SECRET").write_bytes(payload)
    with pytest.raises(DependencyUnavailableError):
        await MountedSecretsProvider(tmp_path).get_secret("SECRET")


async def test_directory_secret_is_rejected(tmp_path: Path) -> None:
    (tmp_path / "SECRET").mkdir()
    with pytest.raises(DependencyUnavailableError):
        await MountedSecretsProvider(tmp_path).get_secret("SECRET")


@pytest.mark.skipif(_MKFIFO is None, reason="POSIX named pipes only")
async def test_named_pipe_is_rejected_without_waiting_for_writer(tmp_path: Path) -> None:
    assert _MKFIFO is not None
    _MKFIFO(tmp_path / "SECRET")
    with pytest.raises(DependencyUnavailableError):
        await MountedSecretsProvider(tmp_path).get_secret("SECRET")


async def test_failed_reload_preserves_all_cached_values(mount: Path) -> None:
    provider = MountedSecretsProvider(mount)
    original = (await provider.get_secret("ART_SIM_APPROVAL_SECRET")).get_secret_value()
    database = (await provider.get_secret("ART_DATABASE_DSN")).get_secret_value()
    (mount / "ART_SIM_APPROVAL_SECRET").write_text("new", encoding="utf-8")
    (mount / "ART_DATABASE_DSN").unlink()
    with pytest.raises(ConfigurationError):
        await provider.reload(("ART_SIM_APPROVAL_SECRET", "ART_DATABASE_DSN"))
    assert (await provider.get_secret("ART_SIM_APPROVAL_SECRET")).get_secret_value() == original
    assert (await provider.get_secret("ART_DATABASE_DSN")).get_secret_value() == database


async def test_replacement_after_resolution_cannot_escape_mount(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mount = tmp_path / "mount"
    mount.mkdir()
    secret = mount / "SECRET"
    secret.write_text("inside", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.write_text("outside", encoding="utf-8")
    # Verify privileges before replacing the file during the actual read.
    _symlink(mount / "PROBE", outside)
    (mount / "PROBE").unlink()
    provider = MountedSecretsProvider(mount)
    resolve = provider._resolve
    replaced = False

    def replace_after_resolution(name: str) -> Path:
        nonlocal replaced
        result = resolve(name)
        if not replaced:
            replaced = True
            secret.unlink()
            secret.symlink_to(outside)
        return result

    monkeypatch.setattr(provider, "_resolve", replace_after_resolution)
    with pytest.raises(DependencyUnavailableError):
        await provider.get_secret("SECRET")
