"""Timeline analysis: deduplication, ordering, gaps, and bursts.

All functions are pure and deterministic: the same input always produces the
same timeline regardless of the order files were supplied in, because events
are sorted with explicit tie-breaks before any analysis runs.
"""

from __future__ import annotations

from collections import Counter
from datetime import timedelta
from typing import Sequence

from .models import Burst, Event, Gap, IngestResult, Timeline


def deduplicate(events: Sequence[Event]) -> tuple[list[Event], int]:
    """Remove duplicate events, keeping the first occurrence of each.

    Returns ``(unique_events, duplicates_removed)``. Input order is preserved
    here; callers sort afterwards for presentation.
    """
    seen: set[str] = set()
    unique: list[Event] = []
    removed = 0
    for event in events:
        fingerprint = event.fingerprint
        if fingerprint in seen:
            removed += 1
            continue
        seen.add(fingerprint)
        unique.append(event)
    return unique, removed


def sort_events(events: Sequence[Event]) -> list[Event]:
    return sorted(events, key=Event.sort_key)


def detect_gaps(
    sorted_events: Sequence[Event], *, threshold_minutes: float = 60.0
) -> list[Gap]:
    """Find quiet periods strictly longer than ``threshold_minutes``.

    A gap usually means one of three things during an incident: the attacker
    went quiet, logging stopped, or a data source is missing. The tool only
    reports the gap; interpreting it stays with the analyst.
    """
    if threshold_minutes < 0:
        raise ValueError("gap threshold must not be negative")
    threshold = timedelta(minutes=threshold_minutes)
    gaps: list[Gap] = []
    for previous, current in zip(sorted_events, sorted_events[1:]):
        delta = current.timestamp - previous.timestamp
        if delta > threshold:
            gaps.append(
                Gap(
                    start=previous.timestamp,
                    end=current.timestamp,
                    duration_seconds=delta.total_seconds(),
                )
            )
    return gaps


def detect_bursts(
    sorted_events: Sequence[Event],
    *,
    window_minutes: float = 10.0,
    threshold: int = 5,
) -> list[Burst]:
    """Find clusters of at least ``threshold`` events within a time window.

    A sliding window marks every event that belongs to at least one dense
    window; overlapping marked runs are merged into a single burst so a long
    brute-force run is reported once, not once per window position.
    """
    if window_minutes <= 0:
        raise ValueError("burst window must be positive")
    if threshold < 2:
        raise ValueError("burst threshold must be at least 2")
    window = timedelta(minutes=window_minutes)
    count = len(sorted_events)
    in_burst = [False] * count

    right = 0
    for left in range(count):
        if right < left:
            right = left
        while (
            right + 1 < count
            and sorted_events[right + 1].timestamp - sorted_events[left].timestamp
            <= window
        ):
            right += 1
        if right - left + 1 >= threshold:
            for index in range(left, right + 1):
                in_burst[index] = True

    bursts: list[Burst] = []
    index = 0
    while index < count:
        if not in_burst[index]:
            index += 1
            continue
        end_index = index
        # Extend while the next event is marked AND close in time: two dense
        # clusters separated by more than the window are separate bursts,
        # even though their marked indices happen to be contiguous.
        while (
            end_index + 1 < count
            and in_burst[end_index + 1]
            and sorted_events[end_index + 1].timestamp
            - sorted_events[end_index].timestamp
            <= window
        ):
            end_index += 1
        cluster = sorted_events[index : end_index + 1]
        bursts.append(
            Burst(
                start=cluster[0].timestamp,
                end=cluster[-1].timestamp,
                event_count=len(cluster),
                event_types=tuple(sorted({e.event_type for e in cluster})),
                sources=tuple(sorted({e.source for e in cluster})),
            )
        )
        index = end_index + 1
    return bursts


def build_timeline(
    ingest: IngestResult,
    *,
    gap_threshold_minutes: float = 60.0,
    burst_window_minutes: float = 10.0,
    burst_threshold: int = 5,
    default_timezone: str = "UTC",
) -> Timeline:
    """Run the full analysis pipeline over an ingestion result."""
    unique, removed = deduplicate(ingest.events)
    ordered = sort_events(unique)
    return Timeline(
        events=ordered,
        gaps=detect_gaps(ordered, threshold_minutes=gap_threshold_minutes),
        bursts=detect_bursts(
            ordered,
            window_minutes=burst_window_minutes,
            threshold=burst_threshold,
        ),
        warnings=list(ingest.warnings),
        duplicates_removed=removed,
        rows_seen=ingest.rows_seen,
        files_read=list(ingest.files_read),
        gap_threshold_minutes=gap_threshold_minutes,
        burst_window_minutes=burst_window_minutes,
        burst_threshold=burst_threshold,
        default_timezone=default_timezone,
    )


def summarise(timeline: Timeline) -> dict:
    """Build the JSON-serialisable summary for a timeline."""
    by_severity = Counter(event.severity for event in timeline.events)
    by_source = Counter(event.source for event in timeline.events)
    by_type = Counter(event.event_type for event in timeline.events)
    return {
        "event_count": len(timeline.events),
        "rows_seen": timeline.rows_seen,
        "duplicates_removed": timeline.duplicates_removed,
        "warning_count": len(timeline.warnings),
        "warnings": list(timeline.warnings),
        "files_read": list(timeline.files_read),
        "default_timezone": timeline.default_timezone,
        "start_utc": timeline.events[0].to_dict()["timestamp_utc"]
        if timeline.events
        else None,
        "end_utc": timeline.events[-1].to_dict()["timestamp_utc"]
        if timeline.events
        else None,
        "duration_seconds": round(timeline.duration_seconds, 3),
        "counts_by_severity": dict(sorted(by_severity.items())),
        "counts_by_source": dict(sorted(by_source.items())),
        "counts_by_event_type": dict(sorted(by_type.items())),
        "gap_threshold_minutes": timeline.gap_threshold_minutes,
        "gaps": [gap.to_dict() for gap in timeline.gaps],
        "burst_window_minutes": timeline.burst_window_minutes,
        "burst_threshold": timeline.burst_threshold,
        "bursts": [burst.to_dict() for burst in timeline.bursts],
        "events": [event.to_dict() for event in timeline.events],
    }
