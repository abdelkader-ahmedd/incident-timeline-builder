"""incident-timeline-builder: merge security events into one UTC timeline."""

from .analysis import build_timeline, deduplicate, detect_bursts, detect_gaps
from .ingest import IngestError, ingest_files
from .models import Burst, Event, Gap, Timeline
from .render import render_json, render_markdown
from .timeparse import parse_timestamp

__version__ = "0.1.0"

__all__ = [
    "Burst",
    "Event",
    "Gap",
    "IngestError",
    "Timeline",
    "__version__",
    "build_timeline",
    "deduplicate",
    "detect_bursts",
    "detect_gaps",
    "ingest_files",
    "parse_timestamp",
    "render_json",
    "render_markdown",
]
