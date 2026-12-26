import unittest
from datetime import datetime, timedelta, timezone

from incident_timeline.analysis import (
    build_timeline,
    deduplicate,
    detect_bursts,
    detect_gaps,
    sort_events,
    summarise,
)
from incident_timeline.models import Event, IngestResult

BASE = datetime(2026, 1, 15, 6, 0, tzinfo=timezone.utc)


def make_event(minutes=0, message="Event", **kwargs):
    defaults = {"source": "auth", "event_type": "failed_login"}
    defaults.update(kwargs)
    return Event(
        timestamp=BASE + timedelta(minutes=minutes), message=message, **defaults
    )


class DeduplicateTests(unittest.TestCase):
    def test_exact_duplicates_removed(self):
        event = make_event(message="Failed login")
        unique, removed = deduplicate([event, event, make_event(1, "Other")])
        self.assertEqual(len(unique), 2)
        self.assertEqual(removed, 1)

    def test_duplicate_across_timezones_and_casing(self):
        # Same instant expressed in +02:00, different case/spacing and a
        # different local event_id: still the same event.
        first = Event(
            timestamp=datetime(2026, 1, 15, 9, 30, tzinfo=timezone.utc),
            source="edr",
            event_type="malware_quarantined",
            message="Quarantined  file",
            host="ws-07",
            event_id="edr-1",
        )
        second = Event(
            timestamp=datetime(
                2026, 1, 15, 11, 30, tzinfo=timezone(timedelta(hours=2))
            ),
            source="EDR",
            event_type="malware_quarantined",
            message="quarantined file",
            host="WS-07",
            event_id="copy-99",
        )
        unique, removed = deduplicate([first, second])
        self.assertEqual((len(unique), removed), (1, 1))

    def test_same_message_at_different_times_is_not_a_duplicate(self):
        unique, removed = deduplicate(
            [make_event(0, "Failed login"), make_event(1, "Failed login")]
        )
        self.assertEqual((len(unique), removed), (2, 0))

    def test_naive_timestamp_rejected_by_model(self):
        with self.assertRaises(ValueError):
            Event(
                timestamp=datetime(2026, 1, 15, 6, 0),
                source="auth",
                event_type="failed_login",
                message="Naive",
            )


class SortTests(unittest.TestCase):
    def test_chronological_with_deterministic_tie_break(self):
        later = make_event(10, "Later")
        same_b = make_event(0, "B event", source="dns")
        same_a = make_event(0, "A event", source="auth")
        ordered = sort_events([later, same_b, same_a])
        self.assertEqual(
            [e.message for e in ordered], ["A event", "B event", "Later"]
        )
        # Reversed input order must not change the output order.
        self.assertEqual(sort_events([same_a, same_b, later]), ordered)


class GapTests(unittest.TestCase):
    def test_gap_above_threshold_detected(self):
        events = sort_events([make_event(0), make_event(30), make_event(200)])
        gaps = detect_gaps(events, threshold_minutes=60)
        self.assertEqual(len(gaps), 1)
        self.assertEqual(gaps[0].duration_minutes, 170)

    def test_gap_exactly_at_threshold_is_not_a_gap(self):
        events = sort_events([make_event(0), make_event(60)])
        self.assertEqual(detect_gaps(events, threshold_minutes=60), [])

    def test_no_gap_for_empty_or_single_event(self):
        self.assertEqual(detect_gaps([], threshold_minutes=60), [])
        self.assertEqual(detect_gaps([make_event(0)], threshold_minutes=60), [])

    def test_negative_threshold_rejected(self):
        with self.assertRaises(ValueError):
            detect_gaps([], threshold_minutes=-1)


class BurstTests(unittest.TestCase):
    def test_burst_detected_and_merged_into_one(self):
        # Six events inside ten minutes: overlapping windows must merge.
        events = sort_events([make_event(m, f"Attempt {m}") for m in range(6)])
        bursts = detect_bursts(events, window_minutes=10, threshold=5)
        self.assertEqual(len(bursts), 1)
        self.assertEqual(bursts[0].event_count, 6)

    def test_below_threshold_is_not_a_burst(self):
        events = sort_events([make_event(m, f"Attempt {m}") for m in range(4)])
        self.assertEqual(detect_bursts(events, window_minutes=10, threshold=5), [])

    def test_spread_out_events_are_not_a_burst(self):
        events = sort_events(
            [make_event(m * 30, f"Attempt {m}") for m in range(6)]
        )
        self.assertEqual(detect_bursts(events, window_minutes=10, threshold=5), [])

    def test_two_separate_bursts(self):
        first = [make_event(m, f"A{m}") for m in range(5)]
        second = [make_event(120 + m, f"B{m}") for m in range(5)]
        bursts = detect_bursts(
            sort_events(first + second), window_minutes=10, threshold=5
        )
        self.assertEqual([b.event_count for b in bursts], [5, 5])

    def test_window_boundary_is_inclusive(self):
        events = sort_events(
            [make_event(m, f"Attempt {m}") for m in (0, 2, 4, 6, 10)]
        )
        bursts = detect_bursts(events, window_minutes=10, threshold=5)
        self.assertEqual(len(bursts), 1)

    def test_invalid_parameters_rejected(self):
        with self.assertRaises(ValueError):
            detect_bursts([], window_minutes=0, threshold=5)
        with self.assertRaises(ValueError):
            detect_bursts([], window_minutes=10, threshold=1)


class BuildTimelineTests(unittest.TestCase):
    def test_full_pipeline_and_summary(self):
        ingest = IngestResult(
            events=[make_event(200, "Late"), make_event(0, "Early"),
                    make_event(0, "Early")],
            warnings=["one bad row"],
            rows_seen=4,
            files_read=["a.csv"],
        )
        timeline = build_timeline(ingest)
        self.assertEqual([e.message for e in timeline.events], ["Early", "Late"])
        self.assertEqual(timeline.duplicates_removed, 1)
        self.assertEqual(len(timeline.gaps), 1)

        summary = summarise(timeline)
        self.assertEqual(summary["event_count"], 2)
        self.assertEqual(summary["warning_count"], 1)
        self.assertEqual(summary["start_utc"], "2026-01-15T06:00:00Z")
        self.assertEqual(summary["counts_by_source"], {"auth": 2})
        self.assertEqual(len(summary["events"]), 2)

    def test_empty_timeline_summary(self):
        summary = summarise(build_timeline(IngestResult()))
        self.assertEqual(summary["event_count"], 0)
        self.assertIsNone(summary["start_utc"])
        self.assertEqual(summary["gaps"], [])
        self.assertEqual(summary["bursts"], [])


if __name__ == "__main__":
    unittest.main()
