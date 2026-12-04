"""Bounded archive IO with no-overwrite publication and verified durable reopening.

Use a dedicated operator-owned directory. POSIX uses pinned directory descriptors and
no-follow opens; Windows also requires an appropriate directory ACL maintained by the
operator, because POSIX mode 0600 does not express Windows ACLs.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

from art_sim.detection.archival import (
    MAX_ARCHIVE_BYTES,
    ArchiveEnvelope,
    SecurityArchive,
    decode_archive,
)

_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_NONBLOCK = getattr(os, "O_NONBLOCK", 0)


class ArchiveFileError(Exception):
    """Archive IO failed; the public error never contains paths or evidence."""


class _Directory:
    def __init__(self, path: Path, descriptor: int | None) -> None:
        self.path = path
        self.descriptor = descriptor

    def open(self, name: str, flags: int, mode: int = 0o600) -> int:
        if self.descriptor is not None:
            return os.open(name, flags | _NOFOLLOW, mode, dir_fd=self.descriptor)
        target = self.path / name
        if target.is_symlink():
            raise ArchiveFileError("Archive symlinks are forbidden")
        return os.open(target, flags | getattr(os, "O_BINARY", 0), mode)

    def unlink(self, name: str) -> None:
        if self.descriptor is not None:
            os.unlink(name, dir_fd=self.descriptor)
        else:
            (self.path / name).unlink()

    def publish(self, temporary: str, name: str) -> None:
        # A hard link atomically creates the final name and fails if it already exists.
        # os.replace would silently overwrite an existing recovery artifact.
        if self.descriptor is not None:
            os.link(temporary, name, src_dir_fd=self.descriptor, dst_dir_fd=self.descriptor,
                    follow_symlinks=False)
        else:
            os.link(self.path / temporary, self.path / name, follow_symlinks=False)

    def sync(self) -> None:
        if self.descriptor is not None:
            os.fsync(self.descriptor)


@contextmanager
def _directory(path: Path) -> Iterator[tuple[_Directory, str]]:
    absolute = Path(os.path.abspath(path))
    if not absolute.name:
        raise ArchiveFileError("Archive must name a file")
    parent = absolute.parent
    descriptors: list[int] = []
    try:
        if os.open in os.supports_dir_fd and _DIRECTORY and _NOFOLLOW:
            descriptor = os.open(parent.anchor, os.O_RDONLY | _DIRECTORY | _NOFOLLOW)
            descriptors.append(descriptor)
            for component in parent.parts[1:]:
                descriptor = os.open(component, os.O_RDONLY | _DIRECTORY | _NOFOLLOW, dir_fd=descriptor)
                descriptors.append(descriptor)
            yield _Directory(parent, descriptor), absolute.name
        else:
            # Portable development fallback: operator-controlled ancestry is required.
            for ancestor in (parent, *parent.parents):
                if ancestor.is_symlink() or not ancestor.is_dir():
                    raise ArchiveFileError("Archive directory must exist without symlinks")
            yield _Directory(parent, None), absolute.name
    except (OSError, ValueError) as error:
        raise ArchiveFileError("Archive file is unavailable or unsafe") from error
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)


def _read(directory: _Directory, name: str) -> bytes:
    descriptor = directory.open(name, os.O_RDONLY | _NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_ARCHIVE_BYTES:
            raise ArchiveFileError("Archive must be a bounded regular file")
        data = stream.read(MAX_ARCHIVE_BYTES + 1)
    if len(data) > MAX_ARCHIVE_BYTES:
        raise ArchiveFileError("Archive exceeds its byte budget")
    return data


def read_archive_file(path: Path, organization_id: str) -> tuple[ArchiveEnvelope, SecurityArchive]:
    """Read one bounded regular file and validate its hash, tenant and selection."""
    with _directory(path) as (directory, name):
        try:
            return decode_archive(_read(directory, name), organization_id)
        except ValueError as error:
            raise ArchiveFileError("Archive integrity or organization validation failed") from error


def write_archive_file(
    path: Path, envelope: ArchiveEnvelope, organization_id: str
) -> tuple[ArchiveEnvelope, SecurityArchive]:
    """Publish without overwrite, fsync, reopen and verify exact bytes before deletion."""
    data = envelope.model_dump_json().encode("utf-8")
    try:
        decode_archive(data, organization_id)
    except ValueError as error:
        raise ArchiveFileError("Archive integrity or organization validation failed") from error
    with _directory(path) as (directory, name):
        temporary = f".{uuid4().hex}.security-archive.tmp"
        created = False
        try:
            descriptor = directory.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            created = True
            with os.fdopen(descriptor, "wb") as stream:
                if os.name == "posix":
                    chmod = getattr(os, "fchmod", None)
                    if chmod is None:
                        raise ArchiveFileError("POSIX archive permissions are unavailable")
                    chmod(stream.fileno(), 0o600)
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            directory.publish(temporary, name)
            directory.unlink(temporary)
            created = False
            directory.sync()
            reopened = _read(directory, name)
            if reopened != data:
                raise ArchiveFileError("Published archive verification failed")
            return decode_archive(reopened, organization_id)
        finally:
            if created:
                directory.unlink(temporary)
