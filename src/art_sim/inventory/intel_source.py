"""File-backed threat-intelligence source (CISA KEV + FIRST EPSS) with change detection.

Downloading the feeds is a deployment job (``scripts/fetch_intel_feeds.py`` on a schedule); this
class only reads the files that job leaves on disk. A file that changes is re-parsed; a file that
turns out malformed never replaces the last good snapshot and the failure is reported in
:meth:`status`, so a broken feed is visible instead of silently ignored.
"""

from __future__ import annotations

import gzip
import os
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path
from threading import Lock

from art_sim.intel.feeds import (
    MAX_FEED_BYTES,
    EpssEntry,
    FeedError,
    IntelSnapshot,
    KevEntry,
    parse_epss_csv,
    parse_kev,
)

_UNREADABLE = "feed file is not readable"


@dataclass(frozen=True, slots=True)
class _Stamp:
    mtime_ns: int
    size: int


def read_feed_file(path: Path) -> bytes:
    """Read a feed file (plain or ``.gz``) with a hard size bound on the *decompressed* bytes."""
    if path.suffix == ".gz":
        with gzip.open(path, "rb") as handle:
            data = handle.read(MAX_FEED_BYTES + 1)
    else:
        with path.open("rb") as handle:
            data = handle.read(MAX_FEED_BYTES + 1)
    if len(data) > MAX_FEED_BYTES:
        raise FeedError("feed exceeds the size bound")
    return data


class FileIntelSource:
    """Serve the latest valid :class:`IntelSnapshot` built from the configured files."""

    def __init__(self, kev_path: Path | None = None, epss_path: Path | None = None) -> None:
        self._kev_path = kev_path
        self._epss_path = epss_path
        self._lock = Lock()
        self._stamps: dict[str, _Stamp] = {}
        self._kev: tuple[dict[str, KevEntry], date | None] | None = None
        self._epss: tuple[dict[str, EpssEntry], date | None] | None = None
        self._errors: dict[str, str] = {}
        self._loaded_at: datetime | None = None

    @property
    def configured(self) -> bool:
        return self._kev_path is not None or self._epss_path is not None

    def snapshot(self) -> IntelSnapshot | None:
        """Latest good snapshot, or ``None`` when no feed has ever loaded."""
        with self._lock:
            self._refresh("kev", self._kev_path)
            self._refresh("epss", self._epss_path)
            if self._kev is None and self._epss is None:
                return None
            kev, released = self._kev if self._kev is not None else ({}, None)
            epss, scored = self._epss if self._epss is not None else ({}, None)
            return IntelSnapshot(
                kev=kev,
                epss=epss,
                kev_released=released,
                epss_scored=scored,
                loaded_at=self._loaded_at or datetime.now(UTC),
            )

    def status(self, today: date | None = None) -> dict[str, object]:
        """Freshness and errors for operators and dashboards; never raises."""
        snap = self.snapshot()
        return {
            "configured": self.configured,
            "kev": self._feed_status("kev", self._kev_path, None if snap is None else snap.kev_released, None if snap is None else len(snap.kev), today),
            "epss": self._feed_status("epss", self._epss_path, None if snap is None else snap.epss_scored, None if snap is None else len(snap.epss), today),
        }

    def _feed_status(
        self, name: str, path: Path | None, published: date | None, entries: int | None, today: date | None
    ) -> dict[str, object]:
        ref = today or datetime.now(UTC).date()
        loaded = (self._kev if name == "kev" else self._epss) is not None
        return {
            "configured": path is not None,
            "loaded": loaded,
            "entries": entries if loaded else None,
            "published": None if published is None else published.isoformat(),
            "age_days": None if published is None else (ref - published).days,
            "error": self._errors.get(name),
        }

    def _refresh(self, name: str, path: Path | None) -> None:
        if path is None:
            return
        try:
            stat = path.stat()
        except OSError:
            self._errors[name] = _UNREADABLE
            return
        stamp = _Stamp(stat.st_mtime_ns, stat.st_size)
        if self._stamps.get(name) == stamp:
            if self._errors.get(name) == _UNREADABLE:
                self._errors.pop(name)  # the same file is readable again
            return
        try:
            raw = read_feed_file(path)
            if name == "kev":
                self._kev = parse_kev(raw)
            else:
                self._epss = parse_epss_csv(raw)
        except (FeedError, OSError, EOFError, gzip.BadGzipFile, UnicodeDecodeError) as exc:
            # Keep the last good data; remember the failure and the stamp so a bad file is
            # not re-parsed on every request.
            self._errors[name] = f"feed rejected: {type(exc).__name__}"
            self._stamps[name] = stamp
            return
        self._stamps[name] = stamp
        self._errors.pop(name, None)
        self._loaded_at = datetime.now(UTC)


def intel_source_from_environment() -> FileIntelSource:
    """Feeds left on disk by ``scripts/fetch_intel_feeds.py`` (``ART_INTEL_KEV_PATH`` / ``ART_INTEL_EPSS_PATH``)."""
    kev = os.getenv("ART_INTEL_KEV_PATH")
    epss = os.getenv("ART_INTEL_EPSS_PATH")
    return FileIntelSource(Path(kev) if kev else None, Path(epss) if epss else None)

