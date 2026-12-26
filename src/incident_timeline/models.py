"""Core data models for the incident timeline builder.

The models are deliberately small, immutable where practical, and free of any
I/O so that ingestion, analysis, and rendering can be tested independently.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

_WHITESPACE = re.compile(r"\s+")


def _normalise_text(value: str) -> str:
    """Collapse whitespace and case-fold text for fingerprinting."""
    return _WHITESPACE.sub(" ", value.strip()).casefold()


@dataclass(frozen=True)
class Event:
    """A single normalised security event.

    ``timestamp`` is always timezone-aware and stored in UTC. Ingestion is
    responsible for converting source timestamps before constructing events;
    the constructor rejects naive datetimes so a timezone bug cannot silently
    leak into sorting, gap, or burst calculations.
    """

    timestamp: datetime
    source: str
    event_type: str
    message: str
    severity: str = "info"
    actor: str = ""
    host: str = ""
    event_id: str = ""
    raw_timestamp: str = ""

    def __post_init__(self) -> None:
        if self.timestamp.tzinfo is None:
            raise ValueError("Event.timestamp must be timezone-aware")
        # Normalise to UTC even if a caller passes another aware timezone.
        object.__setattr__(
            self, "timestamp", self.timestamp.astimezone(timezone.utc)
        )
        object.__setattr__(self, "severity", self.severity.strip().lower() or "info")
        object.__setattr__(self, "source", self.source.strip() or "unknown")
        object.__setattr__(self, "event_type", self.event_type.strip() or "event")
        object.__setattr__(self, "message", self.message.strip())

    @property
    def fingerprint(self) -> str:
        """Stable identity used for deduplication.

        Two records are duplicates when they describe the same instant, from
        the same source, with the same type/actor/host/message — even if the
        original files expressed the timestamp in different timezones or used
        different capitalisation/spacing. ``event_id`` is intentionally not
        part of the fingerprint: the same event exported by two tools often
        carries two different local IDs.
        """
        parts = [
            self.timestamp.isoformat(),
            _normalise_text(self.source),
            _normalise_text(self.event_type),
            _normalise_text(self.actor),
            _normalise_text(self.host),
            _normalise_text(self.message),
        ]
        return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()

    def sort_key(self) -> tuple:
        """Deterministic chronological ordering with stable tie-breaks."""
        return (
            self.timestamp,
            _normalise_text(self.source),
            _normalise_text(self.event_type),
            _normalise_text(self.actor),
            _normalise_text(self.host),
            _normalise_text(self.message),
            self.event_id,
        )

    def to_dict(self) -> dict:
        return {
            "timestamp_utc": format_utc(self.timestamp),
            "source": self.source,
            "event_type": self.event_type,
            "severity": self.severity,
            "actor": self.actor,
            "host": self.host,
            "message": self.message,
            "event_id": self.event_id,
            "raw_timestamp": self.raw_timestamp,
            "fingerprint": self.fingerprint,
        }


def format_utc(value: datetime) -> str:
    """Format an aware datetime as ISO 8601 UTC with a ``Z`` suffix."""
    if value.tzinfo is None:
        raise ValueError("format_utc requires a timezone-aware datetime")
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class Gap:
    """A quiet period between consecutive events longer than a threshold."""

    start: datetime  # timestamp of the event before the gap
    end: datetime  # timestamp of the event after the gap
    duration_seconds: float

    @property
    def duration_minutes(self) -> float:
        return self.duration_seconds / 60.0

    def to_dict(self) -> dict:
        return {
            "start_utc": format_utc(self.start),
            "end_utc": format_utc(self.end),
            "duration_seconds": round(self.duration_seconds, 3),
            "duration_minutes": round(self.duration_minutes, 3),
        }


@dataclass(frozen=True)
class Burst:
    """A cluster of events dense enough to cross the burst threshold."""

    start: datetime
    end: datetime
    event_count: int
    event_types: tuple[str, ...] = ()
    sources: tuple[str, ...] = ()

    @property
    def duration_seconds(self) -> float:
        return (self.end - self.start).total_seconds()

    def to_dict(self) -> dict:
        return {
            "start_utc": format_utc(self.start),
            "end_utc": format_utc(self.end),
            "event_count": self.event_count,
            "duration_seconds": round(self.duration_seconds, 3),
            "event_types": list(self.event_types),
            "sources": list(self.sources),
        }


@dataclass
class IngestResult:
    """Events plus non-fatal problems found while reading input files."""

    events: list[Event] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    rows_seen: int = 0
    files_read: list[str] = field(default_factory=list)


@dataclass
class Timeline:
    """The analysed result: ordered events, gaps, bursts, and provenance."""

    events: list[Event]
    gaps: list[Gap]
    bursts: list[Burst]
    warnings: list[str] = field(default_factory=list)
    duplicates_removed: int = 0
    rows_seen: int = 0
    files_read: list[str] = field(default_factory=list)
    gap_threshold_minutes: float = 60.0
    burst_window_minutes: float = 10.0
    burst_threshold: int = 5
    default_timezone: str = "UTC"

    @property
    def start(self) -> datetime | None:
        return self.events[0].timestamp if self.events else None

    @property
    def end(self) -> datetime | None:
        return self.events[-1].timestamp if self.events else None

    @property
    def duration_seconds(self) -> float:
        if len(self.events) < 2:
            return 0.0
        return (self.events[-1].timestamp - self.events[0].timestamp).total_seconds()
