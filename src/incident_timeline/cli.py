"""Command-line interface.

Examples
--------
Build a Markdown report and a JSON summary from the bundled sample::

    python -m incident_timeline build examples/sample-incident.csv \
        examples/sample-incident.json \
        --markdown-output timeline.md --json-output timeline.json

Check inputs without generating a report::

    python -m incident_timeline validate examples/sample-incident.csv
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .analysis import build_timeline
from .ingest import IngestError, ingest_files
from .render import render_json, render_markdown
from .timeparse import TimestampError, resolve_timezone

EXIT_OK = 0
EXIT_INPUT_ERROR = 2
EXIT_STRICT_WARNINGS = 3


def _add_common_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "inputs",
        nargs="+",
        metavar="INPUT",
        help="CSV/JSON/JSONL event files to ingest (merged in order)",
    )
    parser.add_argument(
        "--default-timezone",
        default="UTC",
        metavar="TZ",
        help="timezone assumed for naive timestamps: UTC, a fixed offset "
        "like +02:00, or an IANA name like Africa/Cairo (default: UTC)",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="exit non-zero if any row was skipped with a warning",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="incident-timeline",
        description=(
            "Merge CSV/JSON security events into a deduplicated, "
            "UTC-normalised incident timeline with gap and burst detection."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")

    build = subparsers.add_parser(
        "build", help="build a Markdown timeline and/or JSON summary"
    )
    _add_common_arguments(build)
    build.add_argument(
        "--title", default="Incident Timeline", help="report title"
    )
    build.add_argument(
        "--gap-threshold-minutes",
        type=float,
        default=60.0,
        metavar="MIN",
        help="report quiet periods longer than this (default: 60)",
    )
    build.add_argument(
        "--burst-window-minutes",
        type=float,
        default=10.0,
        metavar="MIN",
        help="sliding window for burst detection (default: 10)",
    )
    build.add_argument(
        "--burst-threshold",
        type=int,
        default=5,
        metavar="N",
        help="events within the window that count as a burst (default: 5)",
    )
    build.add_argument(
        "--markdown-output",
        metavar="PATH",
        help="write the Markdown timeline to PATH ('-' for stdout)",
    )
    build.add_argument(
        "--json-output",
        metavar="PATH",
        help="write the JSON summary to PATH ('-' for stdout)",
    )
    build.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="format printed to stdout when no output path is given "
        "(default: markdown)",
    )

    validate = subparsers.add_parser(
        "validate",
        help="ingest inputs and report row/event/warning counts only",
    )
    _add_common_arguments(validate)
    return parser


def _write_output(text: str, destination: str) -> None:
    if destination == "-":
        sys.stdout.write(text)
        return
    path = Path(destination)
    if path.parent and not path.parent.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    print(f"wrote {path}", file=sys.stderr)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return EXIT_INPUT_ERROR

    try:
        resolve_timezone(args.default_timezone)
    except TimestampError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    try:
        ingest = ingest_files(args.inputs, default_timezone=args.default_timezone)
    except IngestError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    for warning in ingest.warnings:
        print(f"warning: {warning}", file=sys.stderr)

    if args.command == "validate":
        print(
            f"files={len(ingest.files_read)} rows={ingest.rows_seen} "
            f"events={len(ingest.events)} warnings={len(ingest.warnings)}"
        )
        if args.strict and ingest.warnings:
            return EXIT_STRICT_WARNINGS
        return EXIT_OK

    # build
    if args.gap_threshold_minutes < 0:
        print("error: --gap-threshold-minutes must not be negative", file=sys.stderr)
        return EXIT_INPUT_ERROR
    if args.burst_window_minutes <= 0 or args.burst_threshold < 2:
        print(
            "error: --burst-window-minutes must be positive and "
            "--burst-threshold at least 2",
            file=sys.stderr,
        )
        return EXIT_INPUT_ERROR
    if args.markdown_output == "-" and args.json_output == "-":
        print(
            "error: Markdown and JSON cannot both be written to stdout; "
            "give one of them a file path",
            file=sys.stderr,
        )
        return EXIT_INPUT_ERROR

    timeline = build_timeline(
        ingest,
        gap_threshold_minutes=args.gap_threshold_minutes,
        burst_window_minutes=args.burst_window_minutes,
        burst_threshold=args.burst_threshold,
        default_timezone=args.default_timezone,
    )

    wrote_anything = False
    try:
        if args.markdown_output:
            _write_output(
                render_markdown(timeline, title=args.title), args.markdown_output
            )
            wrote_anything = True
        if args.json_output:
            _write_output(render_json(timeline, title=args.title), args.json_output)
            wrote_anything = True
    except OSError as exc:
        print(f"error: cannot write output: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    if not wrote_anything:
        if args.format == "json":
            sys.stdout.write(render_json(timeline, title=args.title))
        else:
            sys.stdout.write(render_markdown(timeline, title=args.title))

    print(
        f"events={len(timeline.events)} rows={timeline.rows_seen} "
        f"duplicates_removed={timeline.duplicates_removed} "
        f"gaps={len(timeline.gaps)} bursts={len(timeline.bursts)} "
        f"warnings={len(timeline.warnings)}",
        file=sys.stderr,
    )
    if args.strict and timeline.warnings:
        return EXIT_STRICT_WARNINGS
    return EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
