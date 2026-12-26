# Incident Timeline Builder

Merge CSV/JSON security-event exports from different tools into one
deduplicated, UTC-normalised incident timeline — with gap and burst
detection — and render it as a Markdown report plus a JSON summary.

Built by [Abdelkader Ahmed](https://github.com/abdelkader-ahmedd) as a
defensive-security lab project at the intersection of AI-assisted tooling and
cybersecurity. It is a local, offline analysis tool: no network calls, no
external services, Python 3.11 standard library only.

## The problem

During an incident, evidence arrives as exports from several systems — VPN
auth logs in local time, EDR events in UTC, DNS logs with different field
names, a ticketing export with naive timestamps. The same event often appears
in two exports, rows arrive out of order, and a few rows are simply broken.
Before any analysis can happen, someone has to merge, deduplicate, and
time-normalise all of it by hand, which is slow and error-prone — and a
timezone mistake quietly reorders the story of the incident.

## What it does

- Ingests **CSV, JSON** (array, `{"events": [...]}`, or single object) and
  **JSON Lines**, merging any number of files in one run.
- Matches field names case-insensitively against aliases (`ts`,
  `@timestamp`, `user`, `hostname`, `category`, …), so exports from different
  tools merge without pre-processing. See
  [docs/input-format.md](docs/input-format.md).
- Normalises every timestamp to **UTC**: `Z`, explicit offsets (`+02:00`,
  `+0200`), naive timestamps interpreted in a configurable default timezone
  (`UTC`, a fixed offset, or an IANA name such as `Africa/Cairo`), and Unix
  epoch seconds/milliseconds. Ambiguous formats are rejected, never guessed.
- **Deduplicates** events that describe the same instant/source/type/actor/
  host/message — even when the two copies expressed the time in different
  timezones or carry different local event IDs.
- Sorts chronologically with deterministic tie-breaks, so the same inputs
  always produce byte-identical reports.
- Detects **gaps** (quiet periods longer than a threshold — possible missing
  logs) and **bursts** (≥ N events within a sliding window, with overlapping
  windows merged into one cluster).
- Treats invalid rows as **warnings, not crashes**: broken rows are skipped,
  listed on stderr, in the Markdown report, and in the JSON summary.
  `--strict` turns warnings into a non-zero exit for CI use.
- Emits a **Markdown timeline** for humans and a **JSON summary** (counts by
  severity/source/type, gaps, bursts, full event list) for other tools.

## Architecture

```
CSV / JSON / JSONL files
        │
        ▼
  ingest.py     field-alias mapping, row validation, warnings
        │
        ▼
  timeparse.py  timestamp parsing, timezone → UTC normalisation
        │
        ▼
  analysis.py   deduplicate → sort → gap detection → burst detection
        │
        ▼
  render.py     Markdown report / JSON summary (log text escaped)
        │
        ▼
  cli.py        build / validate commands, exit codes
```

| Module | Responsibility |
| --- | --- |
| `src/incident_timeline/models.py` | `Event`, `Gap`, `Burst`, `Timeline`; fingerprinting |
| `src/incident_timeline/timeparse.py` | Timestamp formats and timezone resolution |
| `src/incident_timeline/ingest.py` | CSV/JSON/JSONL reading, aliases, warnings |
| `src/incident_timeline/analysis.py` | Dedupe, sorting, gaps, bursts, summary |
| `src/incident_timeline/render.py` | Markdown/JSON output with escaping |
| `src/incident_timeline/cli.py` | `build` and `validate` commands |

Each stage is a pure function over the previous stage's output, so ingestion,
analysis, and rendering are unit-tested independently.

## Quick start

Requires Python 3.11+. No dependencies to install.

```bash
git clone https://github.com/abdelkader-ahmedd/incident-timeline-builder.git
cd incident-timeline-builder

# Build a report from the bundled sample incident
PYTHONPATH=src python3 -m incident_timeline build \
    examples/sample-incident.csv examples/sample-incident.json \
    --markdown-output timeline.md --json-output timeline.json

# Or print to stdout, and check inputs without building a report
PYTHONPATH=src python3 -m incident_timeline build examples/sample-incident.csv
PYTHONPATH=src python3 -m incident_timeline validate examples/sample-incident.csv

# Naive timestamps in your exports are Cairo time? Say so explicitly:
PYTHONPATH=src python3 -m incident_timeline build events.csv \
    --default-timezone Africa/Cairo --gap-threshold-minutes 30 \
    --burst-window-minutes 5 --burst-threshold 8
```

`pip install .` also works and provides an `incident-timeline` command.

## Example

The sample incident in [`examples/`](examples/) is fictional lab data
designed to exercise the whole pipeline deterministically: mixed timezones
(`Z`, `+02:00`, one naive timestamp), one duplicate inside the CSV, the same
EDR event duplicated across CSV and JSON in different timezones, a
failed-login burst ending in a successful login, a 2h 24m quiet gap, and one
broken row in each file.

```bash
PYTHONPATH=src python3 -m incident_timeline build \
    examples/sample-incident.csv examples/sample-incident.json
```

Excerpt of the output (stderr summary line last):

```markdown
## Summary

- **Window:** 2026-01-15T06:00:00Z → 2026-01-15T10:40:00Z (4h 40m)
- **Events:** 16
- **Rows read:** 20
- **Duplicates removed:** 2
- **Warnings:** 2

## Gaps (quiet periods over 60 minutes)

| Gap start (UTC) | Gap end (UTC) | Duration |
| --- | --- | --- |
| 2026-01-15T07:06:00Z | 2026-01-15T09:30:00Z | 2h 24m |

## Bursts (≥ 5 events within 10 minutes)

| Burst start (UTC) | Burst end (UTC) | Events | Types | Sources |
| --- | --- | ---: | --- | --- |
| 2026-01-15T07:00:00Z | 2026-01-15T07:06:00Z | 6 | failed_login, successful_login | auth |
```

```text
events=16 rows=20 duplicates_removed=2 gaps=1 bursts=1 warnings=2
```

## Features

- `build` command: Markdown and/or JSON output to files or stdout,
  configurable title, gap threshold, burst window/threshold, and default
  timezone.
- `validate` command: ingest-only check with row/event/warning counts.
- Exit codes: `0` success, `2` input/usage error, `3` warnings under
  `--strict`.
- Severity synonym normalisation (`warn` → `medium`, `alert` → `high`, …).
- BOM-tolerant CSV reading, quoted fields, blank-line skipping.
- Fully offline and deterministic; standard library only.

## Security model / threat model

This is a defensive, authorised-use analysis tool. It only reads files you
point it at and writes reports where you tell it to.

- **Untrusted log text:** event messages come from log exports and may be
  attacker-influenced. Markdown output escapes pipes and newlines so a
  crafted log line cannot break out of its table cell or inject report
  structure. Treat generated reports as containing untrusted text when
  embedding them elsewhere.
- **No network, no execution:** the tool makes no network calls, runs no
  subprocesses, and never evaluates input as code. JSON is parsed with the
  standard `json` module; there is no pickle/YAML-style deserialisation.
- **Fail loud on missing sources:** a missing/unparseable input file is a
  hard error rather than a silently shorter timeline. Skipped rows are
  always surfaced as warnings.
- **Sensitive data:** incident exports can contain usernames, hostnames, and
  internal addresses. Reports inherit that sensitivity — store and share
  them accordingly. The bundled examples are fictional (documentation-range
  IP, invented users/hosts) and contain no real data or secrets.
- **Authorised use only:** use it on logs you are authorised to analyse.

## Limitations

- Deduplication is exact-match on the normalised fingerprint: near-duplicates
  with reworded messages will not merge, and genuinely repeated identical
  events within the same second will collapse into one.
- Burst detection counts all event types together; it does not group by
  actor/host or score severity. Thresholds are the analyst's choice — the
  defaults (5 events / 10 minutes, 60-minute gaps) are starting points, not
  tuned detection rules, and no detection-accuracy claim is made.
- Timestamp formats are deliberately conservative: ambiguous day/month
  orderings are rejected with a warning instead of guessed.
- Everything is loaded into memory; this targets incident-sized exports
  (thousands to low millions of rows), not streaming SIEM-scale ingestion.
- IANA timezone names depend on the system tz database being present;
  fixed offsets and `UTC` always work.
- A gap is reported, not explained: it can mean a quiet attacker, stopped
  logging, or a missing source. Interpretation stays with the analyst.

## Roadmap

- Optional grouping of bursts by actor/host and per-source gap analysis.
- Additional input formats (syslog, CEF) behind the same event model.
- A `--since`/`--until` window filter and severity filter.
- HTML report output with the same escaping guarantees.
- Fuzzy/near-duplicate detection as an opt-in, clearly-labelled mode.

## Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

The suite covers timezone conversion (including cross-timezone duplicates
and midnight crossings), CSV/JSON/JSONL ingestion edge cases, deduplication,
gap/burst boundaries, Markdown escaping of hostile log text, CLI exit codes,
and the exact expected numbers for the bundled sample incident. CI runs it
on Python 3.11 and 3.12.

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 Abdelkader Ahmed.
