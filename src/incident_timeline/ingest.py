"""Ingestion of CSV and JSON security-event exports.

Field names are matched case-insensitively against a small alias table so
exports from different tools (``ts``, ``@timestamp``, ``user``, ``hostname``…)
can be merged without pre-processing. Invalid rows produce warnings and are
skipped; a file that cannot be read at all (missing, malformed JSON, unknown
extension) raises :class:`IngestError` because silently dropping a whole
source would misrepresent the incident.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Iterable, Mapping, Sequence

from .models import Event, IngestResult
from .timeparse import TimestampError, parse_timestamp

# Canonical field -> accepted aliases (all compared lower-cased).
FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "timestamp": ("timestamp", "time", "ts", "@timestamp", "datetime", "date", "event_time"),
    "source": ("source", "tool", "sensor", "log_source", "origin"),
    "event_type": ("event_type", "type", "category", "action", "event", "name"),
    "severity": ("severity", "level", "priority", "risk"),
    "actor": ("actor", "user", "username", "account", "principal"),
    "host": ("host", "hostname", "device", "asset", "machine", "dst_host"),
    "message": ("message", "description", "detail", "details", "summary", "msg"),
    "event_id": ("event_id", "id", "uid", "record_id"),
}

_ALIAS_TO_FIELD = {
    alias: field for field, aliases in FIELD_ALIASES.items() for alias in aliases
}

SEVERITY_ALIASES = {
    "critical": "critical",
    "crit": "critical",
    "high": "high",
    "medium": "medium",
    "med": "medium",
    "moderate": "medium",
    "low": "low",
    "info": "info",
    "informational": "info",
    "warning": "medium",
    "warn": "medium",
    "error": "high",
    "alert": "high",
}


class IngestError(RuntimeError):
    """Raised when an entire input file cannot be ingested."""


def _canonical_row(row: Mapping) -> dict[str, str]:
    """Map a raw record's keys onto canonical field names (first match wins)."""
    canonical: dict[str, str] = {}
    for key, value in row.items():
        if key is None:
            continue
        field = _ALIAS_TO_FIELD.get(str(key).strip().lower())
        if field is None or field in canonical:
            continue
        canonical[field] = "" if value is None else str(value).strip()
    return canonical


def row_to_event(
    row: Mapping, *, default_timezone: str = "UTC", origin: str = "row"
) -> Event:
    """Convert one raw record to an :class:`Event` or raise ``ValueError``."""
    fields = _canonical_row(row)
    raw_ts = fields.get("timestamp", "")
    try:
        timestamp = parse_timestamp(raw_ts, default_timezone)
    except TimestampError as exc:
        raise ValueError(f"{origin}: {exc}") from exc

    message = fields.get("message", "")
    event_type = fields.get("event_type", "")
    if not message and not event_type:
        raise ValueError(f"{origin}: row has neither a message nor an event type")
    if not message:
        message = event_type

    severity_raw = fields.get("severity", "").lower()
    severity = SEVERITY_ALIASES.get(severity_raw, severity_raw or "info")

    return Event(
        timestamp=timestamp,
        source=fields.get("source", "") or "unknown",
        event_type=event_type or "event",
        message=message,
        severity=severity,
        actor=fields.get("actor", ""),
        host=fields.get("host", ""),
        event_id=fields.get("event_id", ""),
        raw_timestamp=raw_ts,
    )


def _ingest_rows(
    rows: Iterable[Mapping],
    *,
    result: IngestResult,
    default_timezone: str,
    label: str,
) -> None:
    for index, row in enumerate(rows, start=1):
        result.rows_seen += 1
        if not isinstance(row, Mapping):
            result.warnings.append(
                f"{label} record {index}: expected an object/row, "
                f"got {type(row).__name__}; skipped"
            )
            continue
        # Skip fully blank rows (common trailing lines in CSV exports)
        # without counting them as data problems.
        if all(value is None or str(value).strip() == "" for value in row.values()):
            result.rows_seen -= 1
            continue
        try:
            result.events.append(
                row_to_event(
                    row,
                    default_timezone=default_timezone,
                    origin=f"{label} record {index}",
                )
            )
        except ValueError as exc:
            result.warnings.append(f"{exc}; skipped")


def ingest_csv(path: Path, *, default_timezone: str = "UTC") -> IngestResult:
    result = IngestResult(files_read=[str(path)])
    try:
        # utf-8-sig tolerates the BOM that spreadsheet exports often add.
        with path.open(newline="", encoding="utf-8-sig") as handle:
            reader = csv.DictReader(handle)
            if reader.fieldnames is None:
                result.warnings.append(f"{path}: empty CSV file (no header row)")
                return result
            known = {
                _ALIAS_TO_FIELD.get(name.strip().lower())
                for name in reader.fieldnames
                if name
            }
            if "timestamp" not in known:
                result.warnings.append(
                    f"{path}: no recognisable timestamp column in header "
                    f"{reader.fieldnames}; every row will be skipped"
                )
            _ingest_rows(
                reader,
                result=result,
                default_timezone=default_timezone,
                label=str(path),
            )
    except OSError as exc:
        raise IngestError(f"cannot read {path}: {exc}") from exc
    return result


def ingest_json(path: Path, *, default_timezone: str = "UTC") -> IngestResult:
    """Ingest a JSON array, an object with an ``events`` array, or JSON Lines."""
    result = IngestResult(files_read=[str(path)])
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise IngestError(f"cannot read {path}: {exc}") from exc
    if not text.strip():
        result.warnings.append(f"{path}: empty JSON file")
        return result

    records: list | None = None
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        payload = None
    if isinstance(payload, list):
        records = payload
    elif isinstance(payload, dict):
        for key in ("events", "records", "results", "data"):
            if isinstance(payload.get(key), list):
                records = payload[key]
                break
        if records is None:
            records = [payload]  # a single event object
    if records is None:
        # Fall back to JSON Lines: one object per line.
        records = []
        for line_number, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                result.warnings.append(
                    f"{path} line {line_number}: invalid JSON; skipped"
                )
        if not records and result.warnings:
            raise IngestError(
                f"{path}: not valid JSON, a JSON array, or JSON Lines"
            )

    _ingest_rows(
        records, result=result, default_timezone=default_timezone, label=str(path)
    )
    return result


def ingest_files(
    paths: Sequence[str | Path], *, default_timezone: str = "UTC"
) -> IngestResult:
    """Ingest several CSV/JSON files into one combined result."""
    combined = IngestResult()
    for raw_path in paths:
        path = Path(raw_path)
        if not path.is_file():
            raise IngestError(f"input file not found: {path}")
        suffix = path.suffix.lower()
        if suffix == ".csv":
            part = ingest_csv(path, default_timezone=default_timezone)
        elif suffix in {".json", ".jsonl", ".ndjson"}:
            part = ingest_json(path, default_timezone=default_timezone)
        else:
            raise IngestError(
                f"unsupported input type {suffix or '(none)'} for {path}: "
                "expected .csv, .json, .jsonl, or .ndjson"
            )
        combined.events.extend(part.events)
        combined.warnings.extend(part.warnings)
        combined.rows_seen += part.rows_seen
        combined.files_read.extend(part.files_read)
    return combined
