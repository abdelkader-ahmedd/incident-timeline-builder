"""Timestamp parsing and timezone normalisation.

Supported inputs
----------------
- ISO 8601 with ``Z``           ``2026-01-15T06:00:00Z``
- ISO 8601 with an offset       ``2026-01-15T08:05:00+02:00`` (also ``+0200``)
- ISO-like with a space         ``2026-01-15 06:10:00``
- Naive timestamps              interpreted in a configurable default timezone
- Unix epoch seconds / millis   ``1768456800`` / ``1768456800000``

The default timezone may be ``UTC``, a fixed offset such as ``+02:00``, or an
IANA name such as ``Africa/Cairo`` (resolved with :mod:`zoneinfo` when the
system tz database is available). Everything returned is aware and in UTC.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone, tzinfo

try:  # zoneinfo is stdlib from 3.9, but tzdata may be absent on some systems.
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
except ImportError:  # pragma: no cover - Python 3.11 always has zoneinfo
    ZoneInfo = None  # type: ignore[assignment]
    ZoneInfoNotFoundError = Exception  # type: ignore[assignment,misc]

_OFFSET_RE = re.compile(r"^([+-])(\d{1,2})(?::?(\d{2}))?$")
_TRAILING_OFFSET_RE = re.compile(r"([+-]\d{2})(\d{2})$")
_EPOCH_RE = re.compile(r"^\d{10}(\.\d+)?$|^\d{13}$")

# Formats tried after ISO parsing, in order. Ambiguous day/month orderings are
# intentionally not guessed: a wrong guess silently corrupts a timeline.
_FALLBACK_FORMATS = (
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d %H:%M",
    "%Y/%m/%d %H:%M:%S",
    "%Y/%m/%d %H:%M",
    "%Y-%m-%d",
)


class TimestampError(ValueError):
    """Raised when a timestamp cannot be parsed unambiguously."""


def resolve_timezone(name: str) -> tzinfo:
    """Resolve ``UTC``, a fixed offset, or an IANA name to a tzinfo object."""
    cleaned = (name or "UTC").strip()
    if cleaned.upper() in {"UTC", "GMT", "Z", "ZULU"}:
        return timezone.utc

    match = _OFFSET_RE.match(cleaned)
    if match:
        sign = 1 if match.group(1) == "+" else -1
        hours = int(match.group(2))
        minutes = int(match.group(3) or 0)
        if hours > 14 or minutes > 59:
            raise TimestampError(f"invalid UTC offset: {name!r}")
        return timezone(sign * timedelta(hours=hours, minutes=minutes), cleaned)

    if ZoneInfo is not None:
        try:
            return ZoneInfo(cleaned)
        except (ZoneInfoNotFoundError, ValueError, KeyError):
            pass
    raise TimestampError(
        f"unknown timezone {name!r}: use UTC, a fixed offset like +02:00, "
        "or an IANA name available on this system (e.g. Africa/Cairo)"
    )


def parse_timestamp(value: object, default_timezone: str = "UTC") -> datetime:
    """Parse ``value`` and return an aware datetime in UTC.

    Raises :class:`TimestampError` for empty or unrecognised values so the
    caller can record a warning and skip the row instead of crashing.
    """
    if value is None:
        raise TimestampError("missing timestamp")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return _from_epoch(float(value))

    text = str(value).strip()
    if not text:
        raise TimestampError("empty timestamp")
    if _EPOCH_RE.match(text):
        return _from_epoch(float(text))

    candidate = text
    if candidate[-1:] in {"Z", "z"}:
        candidate = candidate[:-1] + "+00:00"
    else:
        # Normalise a trailing +0200 offset to +02:00 for fromisoformat.
        candidate = _TRAILING_OFFSET_RE.sub(r"\1:\2", candidate)

    parsed: datetime | None = None
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        for fmt in _FALLBACK_FORMATS:
            try:
                parsed = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
    if parsed is None:
        raise TimestampError(f"unrecognised timestamp format: {value!r}")

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=resolve_timezone(default_timezone))
    return parsed.astimezone(timezone.utc)


def _from_epoch(number: float) -> datetime:
    # 13-digit values are treated as milliseconds, 10-digit as seconds.
    seconds = number / 1000.0 if abs(number) >= 1e12 else number
    try:
        return datetime.fromtimestamp(seconds, tz=timezone.utc)
    except (OverflowError, OSError, ValueError) as exc:
        raise TimestampError(f"epoch timestamp out of range: {number!r}") from exc
