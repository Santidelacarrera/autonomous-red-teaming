"""Strict, offline parsers for CISA KEV and FIRST EPSS feed files.

These functions only *parse bytes/text you already fetched*. Downloading the feeds is a
deployment concern (egress allow-list, schedule, integrity) and is intentionally not done here,
so the core stays free of outbound network access. Input is bounded and every field validated;
a malformed record is rejected, never coerced.
"""

from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass
from datetime import UTC, date, datetime

_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
MAX_FEED_BYTES = 64 * 1024 * 1024
MAX_ROWS = 600_000
# Publication floors (enforced by the downloader, not the parsers). An empty or truncated feed
# parses fine but would atomically replace good data and silently zero the KEV/EPSS factors for
# every CVE. Real feeds are ~1.8k KEV and ~400k EPSS rows; KEV never shrinks much, so these
# sit far below normal and far above "empty/garbage".
MIN_KEV_ENTRIES = 500
MIN_EPSS_ENTRIES = 10_000


class FeedError(ValueError):
    """Raised for malformed or oversized feed content."""


@dataclass(frozen=True, slots=True)
class KevEntry:
    """One Known Exploited Vulnerability: exploited in the wild *somewhere*, not necessarily here."""

    cve_id: str
    date_added: date
    ransomware_use: bool
    due_date: date | None


@dataclass(frozen=True, slots=True)
class EpssEntry:
    """EPSS: probability (0-1) of exploitation activity in the next 30 days, plus percentile."""

    cve_id: str
    score: float
    percentile: float


@dataclass(frozen=True, slots=True)
class IntelSnapshot:
    """Immutable view of the feeds as of a point in time (for staleness and audit)."""

    kev: dict[str, KevEntry]
    epss: dict[str, EpssEntry]
    kev_released: date | None
    epss_scored: date | None
    loaded_at: datetime

    def age_days(self, today: date | None = None) -> dict[str, int | None]:
        """Days since each feed was published; ``None`` when that feed is absent."""
        ref = today or datetime.now(UTC).date()
        return {
            "kev": None if self.kev_released is None else (ref - self.kev_released).days,
            "epss": None if self.epss_scored is None else (ref - self.epss_scored).days,
        }


def parse_kev(raw: bytes | str) -> tuple[dict[str, KevEntry], date | None]:
    """Parse the CISA KEV JSON catalogue."""
    data = _bounded(raw)
    try:
        doc = json.loads(data)
    except json.JSONDecodeError as exc:
        raise FeedError("KEV feed is not valid JSON") from exc
    items = doc.get("vulnerabilities") if isinstance(doc, dict) else None
    if not isinstance(items, list) or len(items) > MAX_ROWS:
        raise FeedError("KEV feed has no bounded 'vulnerabilities' list")
    entries: dict[str, KevEntry] = {}
    for item in items:
        if not isinstance(item, dict):
            raise FeedError("KEV entry is not an object")
        cve = item.get("cveID")
        if not isinstance(cve, str) or not _CVE.match(cve):
            raise FeedError(f"KEV entry has an invalid cveID: {cve!r}")
        entries[cve] = KevEntry(
            cve_id=cve,
            date_added=_date(item.get("dateAdded"), "dateAdded"),
            ransomware_use=str(item.get("knownRansomwareCampaignUse", "")).lower() == "known",
            due_date=_date(item["dueDate"], "dueDate") if item.get("dueDate") else None,
        )
    released = doc.get("dateReleased")
    return entries, _date(released[:10], "dateReleased") if isinstance(released, str) else None


def parse_epss_csv(raw: bytes | str) -> tuple[dict[str, EpssEntry], date | None]:
    """Parse the FIRST EPSS daily CSV (optional ``#model_version,score_date`` header comment)."""
    text = _bounded(raw)
    scored: date | None = None
    lines = text.splitlines()
    if lines and lines[0].startswith("#"):
        match = re.search(r"score_date:(\d{4}-\d{2}-\d{2})", lines[0])
        if match:
            scored = _date(match.group(1), "score_date")
        lines = lines[1:]
    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    if reader.fieldnames is None or {"cve", "epss", "percentile"} - set(reader.fieldnames):
        raise FeedError("EPSS CSV must have cve, epss, percentile columns")
    entries: dict[str, EpssEntry] = {}
    for count, row in enumerate(reader, start=1):
        if count > MAX_ROWS:
            raise FeedError("EPSS CSV exceeds the row bound")
        cve = row["cve"]
        if not _CVE.match(cve):
            raise FeedError(f"EPSS row has an invalid cve: {cve!r}")
        try:
            score, percentile = float(row["epss"]), float(row["percentile"])
        except ValueError as exc:
            raise FeedError(f"EPSS row for {cve} has a non-numeric score") from exc
        if not (0.0 <= score <= 1.0 and 0.0 <= percentile <= 1.0):
            raise FeedError(f"EPSS row for {cve} is outside [0, 1]")
        entries[cve] = EpssEntry(cve, score, percentile)
    return entries, scored


def build_snapshot(
    *, kev_raw: bytes | str | None = None, epss_raw: bytes | str | None = None
) -> IntelSnapshot:
    """Combine whichever feeds are available; a missing feed stays missing (never defaulted)."""
    kev, released = parse_kev(kev_raw) if kev_raw is not None else ({}, None)
    epss, scored = parse_epss_csv(epss_raw) if epss_raw is not None else ({}, None)
    return IntelSnapshot(
        kev=kev,
        epss=epss,
        kev_released=released if kev_raw is not None else None,
        epss_scored=scored,
        loaded_at=datetime.now(UTC),
    )


def _bounded(raw: bytes | str) -> str:
    if len(raw) > MAX_FEED_BYTES:
        raise FeedError("feed exceeds the size bound")
    return raw.decode("utf-8") if isinstance(raw, bytes) else raw


def _date(value: object, field: str) -> date:
    if not isinstance(value, str):
        raise FeedError(f"{field} is missing or not a string")
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise FeedError(f"{field} is not an ISO date: {value!r}") from exc
