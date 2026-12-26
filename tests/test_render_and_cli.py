import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path

from incident_timeline.analysis import build_timeline
from incident_timeline.cli import main
from incident_timeline.models import Event, IngestResult
from incident_timeline.render import render_json, render_markdown

REPO_ROOT = Path(__file__).resolve().parents[1]
SAMPLE_CSV = REPO_ROOT / "examples" / "sample-incident.csv"
SAMPLE_JSON = REPO_ROOT / "examples" / "sample-incident.json"


def timeline_with(message="Normal event"):
    event = Event(
        timestamp=datetime(2026, 1, 15, 6, 0, tzinfo=timezone.utc),
        source="auth",
        event_type="failed_login",
        message=message,
    )
    return build_timeline(IngestResult(events=[event], rows_seen=1))


class RenderTests(unittest.TestCase):
    def test_markdown_escapes_pipes_and_newlines_in_log_text(self):
        markdown = render_markdown(
            timeline_with("evil | pipe\n| injected | row |")
        )
        self.assertIn("evil \\| pipe", markdown)
        # The injected text must stay inside its table cell (one line).
        timeline_rows = [
            line for line in markdown.splitlines() if "evil" in line
        ]
        self.assertEqual(len(timeline_rows), 1)
        self.assertIn("injected", timeline_rows[0])

    def test_markdown_has_all_sections(self):
        markdown = render_markdown(timeline_with(), title="My Incident")
        for section in (
            "# My Incident",
            "## Summary",
            "## Gaps",
            "## Bursts",
            "## Timeline",
            "2026-01-15T06:00:00Z",
        ):
            self.assertIn(section, markdown)

    def test_json_is_parseable_and_complete(self):
        payload = json.loads(render_json(timeline_with()))
        self.assertEqual(payload["event_count"], 1)
        self.assertEqual(payload["events"][0]["source"], "auth")
        self.assertIn("fingerprint", payload["events"][0])

    def test_empty_timeline_renders(self):
        empty = build_timeline(IngestResult())
        self.assertIn("no events", render_markdown(empty))
        self.assertEqual(json.loads(render_json(empty))["event_count"], 0)


class CliTests(unittest.TestCase):
    def run_cli(self, argv):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_help_exits_zero(self):
        with self.assertRaises(SystemExit) as caught:
            with redirect_stdout(io.StringIO()):
                main(["--help"])
        self.assertEqual(caught.exception.code, 0)

    def test_no_command_shows_help_and_fails(self):
        code, stdout, _ = self.run_cli([])
        self.assertEqual(code, 2)
        self.assertIn("usage:", stdout)

    def test_build_sample_to_stdout_markdown(self):
        code, stdout, stderr = self.run_cli(
            ["build", str(SAMPLE_CSV), str(SAMPLE_JSON)]
        )
        self.assertEqual(code, 0)
        self.assertIn("**Events:** 16", stdout)
        self.assertIn("duplicates_removed=2", stderr)

    def test_build_sample_json_format(self):
        code, stdout, _ = self.run_cli(
            ["build", str(SAMPLE_CSV), str(SAMPLE_JSON), "--format", "json"]
        )
        self.assertEqual(code, 0)
        payload = json.loads(stdout)
        self.assertEqual(payload["event_count"], 16)
        self.assertEqual(len(payload["gaps"]), 1)
        self.assertEqual(len(payload["bursts"]), 1)

    def test_build_writes_both_output_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            md_path = Path(tmp) / "out" / "timeline.md"
            json_path = Path(tmp) / "out" / "timeline.json"
            code, _, _ = self.run_cli(
                [
                    "build",
                    str(SAMPLE_CSV),
                    "--markdown-output",
                    str(md_path),
                    "--json-output",
                    str(json_path),
                ]
            )
            self.assertEqual(code, 0)
            self.assertIn("## Timeline", md_path.read_text(encoding="utf-8"))
            self.assertGreater(
                json.loads(json_path.read_text(encoding="utf-8"))["event_count"], 0
            )

    def test_validate_command(self):
        code, stdout, _ = self.run_cli(["validate", str(SAMPLE_CSV)])
        self.assertEqual(code, 0)
        self.assertIn("rows=16", stdout)
        self.assertIn("warnings=1", stdout)

    def test_strict_mode_fails_on_warnings(self):
        code, _, _ = self.run_cli(["validate", str(SAMPLE_CSV), "--strict"])
        self.assertEqual(code, 3)
        code, _, _ = self.run_cli(
            ["build", str(SAMPLE_CSV), "--strict", "--format", "json"]
        )
        self.assertEqual(code, 3)

    def test_missing_input_is_input_error(self):
        code, _, stderr = self.run_cli(["build", "does-not-exist.csv"])
        self.assertEqual(code, 2)
        self.assertIn("not found", stderr)

    def test_invalid_timezone_and_thresholds_are_input_errors(self):
        code, _, _ = self.run_cli(
            ["build", str(SAMPLE_CSV), "--default-timezone", "Mars/Olympus"]
        )
        self.assertEqual(code, 2)
        code, _, _ = self.run_cli(
            ["build", str(SAMPLE_CSV), "--burst-threshold", "1"]
        )
        self.assertEqual(code, 2)

    def test_both_outputs_to_stdout_rejected(self):
        code, _, stderr = self.run_cli(
            [
                "build",
                str(SAMPLE_CSV),
                "--markdown-output",
                "-",
                "--json-output",
                "-",
            ]
        )
        self.assertEqual(code, 2)
        self.assertIn("stdout", stderr)

    def test_default_timezone_flag_shifts_naive_events(self):
        # With +02:00 as the default, the naive 06:10 row becomes 04:10 UTC
        # and therefore the first event in the timeline.
        code, stdout, _ = self.run_cli(
            [
                "build",
                str(SAMPLE_CSV),
                "--format",
                "json",
                "--default-timezone",
                "+02:00",
            ]
        )
        self.assertEqual(code, 0)
        payload = json.loads(stdout)
        self.assertEqual(payload["start_utc"], "2026-01-15T04:10:00Z")


class SampleIncidentTests(unittest.TestCase):
    """The bundled sample must keep demonstrating dedupe/gap/burst exactly."""

    def test_sample_numbers(self):
        from incident_timeline import ingest_files

        ingest = ingest_files([SAMPLE_CSV, SAMPLE_JSON])
        timeline = build_timeline(ingest)
        self.assertEqual(timeline.rows_seen, 20)
        self.assertEqual(len(timeline.events), 16)
        self.assertEqual(timeline.duplicates_removed, 2)
        self.assertEqual(len(timeline.warnings), 2)
        self.assertEqual(len(timeline.gaps), 1)
        self.assertEqual(timeline.gaps[0].duration_minutes, 144)
        self.assertEqual(len(timeline.bursts), 1)
        self.assertEqual(timeline.bursts[0].event_count, 6)
        timestamps = [e.timestamp for e in timeline.events]
        self.assertEqual(timestamps, sorted(timestamps))


if __name__ == "__main__":
    unittest.main()
