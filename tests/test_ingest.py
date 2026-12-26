import json
import tempfile
import unittest
from pathlib import Path

from incident_timeline.ingest import IngestError, ingest_files, row_to_event


class RowToEventTests(unittest.TestCase):
    def test_aliases_and_severity_normalisation(self):
        event = row_to_event(
            {
                "@timestamp": "2026-01-15T08:05:00+02:00",
                "tool": "auth",
                "category": "failed_login",
                "level": "WARN",
                "user": "alice",
                "hostname": "vpn-gateway",
                "description": "Failed login",
                "id": "a-1",
            }
        )
        self.assertEqual(event.timestamp.hour, 6)  # normalised to UTC
        self.assertEqual(event.severity, "medium")
        self.assertEqual(event.actor, "alice")
        self.assertEqual(event.host, "vpn-gateway")
        self.assertEqual(event.event_id, "a-1")

    def test_defaults_for_optional_fields(self):
        event = row_to_event(
            {"timestamp": "2026-01-15T06:00:00Z", "message": "Something happened"}
        )
        self.assertEqual(event.source, "unknown")
        self.assertEqual(event.event_type, "event")
        self.assertEqual(event.severity, "info")

    def test_message_falls_back_to_event_type(self):
        event = row_to_event(
            {"timestamp": "2026-01-15T06:00:00Z", "event_type": "port_scan"}
        )
        self.assertEqual(event.message, "port_scan")

    def test_missing_timestamp_and_empty_row_raise(self):
        with self.assertRaises(ValueError):
            row_to_event({"message": "no time"})
        with self.assertRaises(ValueError):
            row_to_event({"timestamp": "2026-01-15T06:00:00Z"})


class IngestFilesTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, content):
        path = self.dir / name
        path.write_text(content, encoding="utf-8")
        return path

    def test_csv_invalid_rows_warn_instead_of_crashing(self):
        path = self.write(
            "events.csv",
            "timestamp,source,event_type,message\n"
            "2026-01-15T06:00:00Z,auth,failed_login,Failed login\n"
            "garbage,auth,failed_login,Broken row\n"
            "\n"
            "2026-01-15T06:05:00Z,auth,successful_login,OK login\n",
        )
        result = ingest_files([path])
        self.assertEqual(len(result.events), 2)
        self.assertEqual(result.rows_seen, 3)  # blank line not counted
        self.assertEqual(len(result.warnings), 1)
        self.assertIn("record 2", result.warnings[0])

    def test_csv_with_bom_and_quoted_commas(self):
        path = self.dir / "bom.csv"
        path.write_bytes(
            "﻿timestamp,source,message\n"
            '2026-01-15T06:00:00Z,edr,"Quarantined file, see report"\n'.encode(
                "utf-8"
            )
        )
        result = ingest_files([path])
        self.assertEqual(len(result.events), 1)
        self.assertIn("Quarantined file, see report", result.events[0].message)

    def test_json_array_events_wrapper_and_single_object(self):
        record = {
            "timestamp": "2026-01-15T06:00:00Z",
            "source": "dns",
            "message": "Query",
        }
        for name, payload in (
            ("array.json", [record]),
            ("wrapper.json", {"events": [record]}),
            ("single.json", record),
        ):
            with self.subTest(name=name):
                result = ingest_files([self.write(name, json.dumps(payload))])
                self.assertEqual(len(result.events), 1)

    def test_json_lines_with_one_bad_line(self):
        good = json.dumps(
            {"timestamp": "2026-01-15T06:00:00Z", "message": "One"}
        )
        path = self.write("events.jsonl", good + "\n{not json\n" + good + "\n")
        result = ingest_files([path])
        self.assertEqual(len(result.events), 2)
        self.assertEqual(len(result.warnings), 1)

    def test_non_object_json_records_warn(self):
        path = self.write("mixed.json", json.dumps([42, "text"]))
        result = ingest_files([path])
        self.assertEqual(result.events, [])
        self.assertEqual(len(result.warnings), 2)

    def test_missing_file_and_bad_extension_are_hard_errors(self):
        with self.assertRaises(IngestError):
            ingest_files([self.dir / "nope.csv"])
        with self.assertRaises(IngestError):
            ingest_files([self.write("events.txt", "hello")])

    def test_unparseable_json_is_a_hard_error(self):
        with self.assertRaises(IngestError):
            ingest_files([self.write("bad.json", "{not json at all")])

    def test_empty_files_warn_but_do_not_crash(self):
        for name in ("empty.csv", "empty.json"):
            with self.subTest(name=name):
                result = ingest_files([self.write(name, "")])
                self.assertEqual(result.events, [])
                self.assertEqual(len(result.warnings), 1)

    def test_multiple_files_merge(self):
        csv_path = self.write(
            "a.csv",
            "timestamp,message\n2026-01-15T06:00:00Z,From CSV\n",
        )
        json_path = self.write(
            "b.json",
            json.dumps(
                [{"timestamp": "2026-01-15T07:00:00Z", "message": "From JSON"}]
            ),
        )
        result = ingest_files([csv_path, json_path])
        self.assertEqual(len(result.events), 2)
        self.assertEqual(len(result.files_read), 2)


if __name__ == "__main__":
    unittest.main()
