import unittest
from datetime import datetime, timezone

from incident_timeline.timeparse import (
    TimestampError,
    parse_timestamp,
    resolve_timezone,
)

UTC = timezone.utc


class ParseTimestampTests(unittest.TestCase):
    def test_z_suffix(self):
        self.assertEqual(
            parse_timestamp("2026-01-15T06:00:00Z"),
            datetime(2026, 1, 15, 6, 0, tzinfo=UTC),
        )

    def test_positive_offset_normalised_to_utc(self):
        self.assertEqual(
            parse_timestamp("2026-01-15T08:05:00+02:00"),
            datetime(2026, 1, 15, 6, 5, tzinfo=UTC),
        )

    def test_negative_offset_crossing_midnight(self):
        self.assertEqual(
            parse_timestamp("2026-01-15T01:30:00-05:00"),
            datetime(2026, 1, 15, 6, 30, tzinfo=UTC),
        )

    def test_offset_without_colon(self):
        self.assertEqual(
            parse_timestamp("2026-01-15T08:05:00+0200"),
            datetime(2026, 1, 15, 6, 5, tzinfo=UTC),
        )

    def test_same_instant_in_different_timezones_is_equal(self):
        self.assertEqual(
            parse_timestamp("2026-01-15T09:30:00Z"),
            parse_timestamp("2026-01-15T11:30:00+02:00"),
        )

    def test_naive_uses_default_utc(self):
        self.assertEqual(
            parse_timestamp("2026-01-15 06:10:00"),
            datetime(2026, 1, 15, 6, 10, tzinfo=UTC),
        )

    def test_naive_uses_configured_fixed_offset(self):
        self.assertEqual(
            parse_timestamp("2026-01-15 08:10:00", default_timezone="+02:00"),
            datetime(2026, 1, 15, 6, 10, tzinfo=UTC),
        )

    def test_naive_uses_iana_timezone_when_available(self):
        try:
            resolve_timezone("Africa/Cairo")
        except TimestampError:
            self.skipTest("system tz database unavailable")
        # Cairo is UTC+2 in January (outside daylight-saving months).
        self.assertEqual(
            parse_timestamp("2026-01-15 08:10:00", default_timezone="Africa/Cairo"),
            datetime(2026, 1, 15, 6, 10, tzinfo=UTC),
        )

    def test_fractional_seconds(self):
        parsed = parse_timestamp("2026-01-15T06:00:00.500Z")
        self.assertEqual(parsed.microsecond, 500_000)

    def test_epoch_seconds_and_milliseconds(self):
        moment = datetime(2026, 1, 15, 6, 0, tzinfo=UTC)
        self.assertEqual(parse_timestamp(str(int(moment.timestamp()))), moment)
        self.assertEqual(
            parse_timestamp(str(int(moment.timestamp() * 1000))), moment
        )
        self.assertEqual(parse_timestamp(moment.timestamp()), moment)

    def test_bare_date_is_midnight_in_default_timezone(self):
        self.assertEqual(
            parse_timestamp("2026-01-15", default_timezone="+02:00"),
            datetime(2026, 1, 14, 22, 0, tzinfo=UTC),
        )

    def test_invalid_values_raise(self):
        for bad in ("", "   ", None, "not-a-timestamp", "15/01/2026 06:00"):
            with self.subTest(bad=bad):
                with self.assertRaises(TimestampError):
                    parse_timestamp(bad)

    def test_unknown_timezone_raises(self):
        with self.assertRaises(TimestampError):
            resolve_timezone("Mars/Olympus")
        with self.assertRaises(TimestampError):
            resolve_timezone("+99:00")

    def test_result_is_always_utc(self):
        parsed = parse_timestamp("2026-01-15T08:05:00+02:00")
        self.assertEqual(parsed.utcoffset().total_seconds(), 0)


if __name__ == "__main__":
    unittest.main()
