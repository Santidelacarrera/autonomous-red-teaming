"""Mounted-directory external secret provider — a real, deployment-owned production adapter.

Resolves named secrets from a mounted secrets directory (one file per secret, the pattern
used by Docker secrets at ``/run/secrets`` and Kubernetes projected secret volumes). It
satisfies ``ExternalSecretProvider`` (declares the EXTERNAL trust boundary) without coupling
the codebase to any cloud SDK. Values are cached; ``reload`` atomically refreshes them.

Security: secret names are strictly validated and the resolved file path is confined to the
base directory, so a crafted name (``../../etc/passwd``) can never escape the mount.
"""

from __future__ import annotations

import asyncio
import os
import re
import stat
from pathlib import Path
from typing import ClassVar

from pydantic import SecretStr

from art_sim.domain.exceptions import ConfigurationError, DependencyUnavailableError
from art_sim.security.secrets import SecretProviderCapability

_NAME = re.compile(r"^[A-Za-z0-9_.-]{3,256}$")
MAX_MOUNTED_SECRET_BYTES = 65_536
_DIRECTORY_FLAG = getattr(os, "O_DIRECTORY", 0)
_NOFOLLOW_FLAG = getattr(os, "O_NOFOLLOW", 0)
_NONBLOCK_FLAG = getattr(os, "O_NONBLOCK", 0)


class MountedSecretsProvider:
    """Read secrets from files in a mounted directory, one file per secret name."""

    deployment_capability: ClassVar[SecretProviderCapability] = SecretProviderCapability.EXTERNAL

    def __init__(self, base_dir: Path) -> None:
        """Bind the provider to a mounted secrets directory that must already exist."""
        self._base = base_dir.resolve()
        if not self._base.is_dir():
            raise ConfigurationError(f"Secrets directory {base_dir!s} does not exist")
        self._cache: dict[str, SecretStr] = {}
        self._lock = asyncio.Lock()

    def _resolve(self, name: str) -> Path:
        # Reject path separators and traversal outright, then confirm containment.
        if not _NAME.match(name) or "/" in name or "\\" in name or ".." in name:
            raise DependencyUnavailableError("Requested secret name is invalid")
        try:
            candidate = (self._base / name).resolve()
        except (OSError, RuntimeError) as error:
            raise DependencyUnavailableError("Requested secret path is unavailable") from error
        # Kubernetes projected keys point through ..data into a generation directory.
        # Their resolved target may be nested, but must remain inside the bound mount.
        if not candidate.is_relative_to(self._base):
            raise DependencyUnavailableError("Requested secret name is invalid")
        return candidate

    async def get_secret(self, name: str) -> SecretStr:
        """Return a cached secret, loading it from the mount on first access."""
        async with self._lock:
            if name in self._cache:
                return self._cache[name]
            value = await self._read(name)
            self._cache[name] = value
            return value

    async def _read(self, name: str) -> SecretStr:
        try:
            raw = await asyncio.to_thread(self._read_file, name)
        except FileNotFoundError as error:
            raise ConfigurationError(f"Required secret {name!r} is not configured") from error
        except (OSError, UnicodeError) as error:
            raise DependencyUnavailableError("Secret storage is unavailable") from error
        value = raw.rstrip("\n")
        if not value:
            raise ConfigurationError(f"Required secret {name!r} is empty")
        return SecretStr(value)

    def _read_file(self, name: str) -> str:
        """Read a bounded regular file, pinning directory descriptors on POSIX.

        Resolve the trusted mount's projected links once, then refuse any new symlink
        during the descriptor walk. Rotation may remove an old generation: fail closed
        and let the caller retry rather than follow a replacement outside the mount.
        """
        candidate = self._resolve(name)
        descriptors: list[int] = []
        try:
            if os.open in os.supports_dir_fd and _DIRECTORY_FLAG and _NOFOLLOW_FLAG and _NONBLOCK_FLAG:
                flags = os.O_RDONLY | _DIRECTORY_FLAG | _NOFOLLOW_FLAG
                directory = os.open(self._base, flags)
                descriptors.append(directory)
                parts = candidate.relative_to(self._base).parts
                if not parts:
                    raise DependencyUnavailableError("Requested secret is not a regular file")
                for part in parts[:-1]:
                    directory = os.open(part, flags, dir_fd=directory)
                    descriptors.append(directory)
                descriptor = os.open(
                    parts[-1], os.O_RDONLY | _NOFOLLOW_FLAG | _NONBLOCK_FLAG,
                    dir_fd=directory,
                )
            else:
                # Development platforms without openat/O_NOFOLLOW still revalidate the
                # target and file identity. The mount and its parent directories must
                # remain operator-controlled; this is not a hostile-filesystem sandbox.
                candidate = self._resolve(name)
                expected = candidate.stat(follow_symlinks=False)
                descriptor = os.open(candidate, os.O_RDONLY | getattr(os, "O_BINARY", 0))
                descriptors.append(descriptor)
                opened = os.fstat(descriptor)
                if (opened.st_dev, opened.st_ino) != (expected.st_dev, expected.st_ino):
                    raise DependencyUnavailableError("Secret target changed during access")
            if descriptor not in descriptors:
                descriptors.append(descriptor)
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                raise DependencyUnavailableError("Requested secret is not a regular file")
            with os.fdopen(descriptor, "rb", closefd=False) as stream:
                encoded = stream.read(MAX_MOUNTED_SECRET_BYTES + 1)
            if len(encoded) > MAX_MOUNTED_SECRET_BYTES:
                raise DependencyUnavailableError("Mounted secret exceeds its byte budget")
            # Match Path.read_text's universal-newline behavior used by this adapter.
            return encoded.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
        finally:
            for descriptor in reversed(descriptors):
                os.close(descriptor)

    async def reload(self, names: tuple[str, ...]) -> None:
        """Atomically refresh selected cached values or retain the last valid set."""
        async with self._lock:
            refreshed = {name: await self._read(name) for name in names}
            self._cache.update(refreshed)

    async def health_check(self) -> None:
        """Verify the mount is present and readable without exposing any value."""
        try:
            await asyncio.to_thread(lambda: list(self._base.iterdir()))
        except OSError as error:
            raise DependencyUnavailableError("Secret storage is unavailable") from error

    async def close(self) -> None:
        """Drop cached secret material from memory."""
        async with self._lock:
            self._cache.clear()
