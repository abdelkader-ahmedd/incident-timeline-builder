# Input format

The builder merges CSV, JSON (array, `{"events": [...]}`, or a single object),
and JSON Lines (`.jsonl` / `.ndjson`) files. All sample data in this
repository is fictional lab data.

## Fields

Field names are matched case-insensitively. The first alias present wins.

| Canonical field | Accepted names |
| --- | --- |
| `timestamp` | `timestamp`, `time`, `ts`, `@timestamp`, `datetime`, `date`, `event_time` |
| `source` | `source`, `tool`, `sensor`, `log_source`, `origin` |
| `event_type` | `event_type`, `type`, `category`, `action`, `event`, `name` |
| `severity` | `severity`, `level`, `priority`, `risk` |
| `actor` | `actor`, `user`, `username`, `account`, `principal` |
| `host` | `host`, `hostname`, `device`, `asset`, `machine`, `dst_host` |
| `message` | `message`, `description`, `detail`, `details`, `summary`, `msg` |
| `event_id` | `event_id`, `id`, `uid`, `record_id` |

A row needs a parseable timestamp and at least a message or an event type.
Anything else is optional and defaults sensibly (`source=unknown`,
`severity=info`). Severity synonyms are normalised (`warn` → `medium`,
`error`/`alert` → `high`, `informational` → `info`).

## Timestamps

Accepted: ISO 8601 with `Z`, ISO 8601 with an offset (`+02:00` or `+0200`),
`YYYY-MM-DD HH:MM:SS`, `YYYY/MM/DD HH:MM:SS`, a bare date, and Unix epoch
seconds or milliseconds. Naive timestamps (no offset) are interpreted in
`--default-timezone` (`UTC`, a fixed offset such as `+02:00`, or an IANA name
such as `Africa/Cairo`). Ambiguous formats such as `01/02/2026` are rejected
with a warning rather than guessed — a wrong guess silently corrupts the
order of an incident timeline.

## Invalid rows

A row with a broken/missing timestamp or no message/type is skipped and
reported as a warning (stderr, the Markdown report, and the JSON summary).
Use `--strict` to make warnings fail the run, e.g. in CI. A file that is
missing, has an unsupported extension, or is not parseable JSON at all is a
hard error: silently dropping a whole source would misrepresent the incident.

## Deduplication

Two records are duplicates when instant (after UTC normalisation), source,
event type, actor, host, and message match, ignoring case and extra
whitespace. `event_id` is deliberately excluded because the same event
exported by two tools usually carries two different local IDs. This means
genuinely repeated identical events at the same second will collapse into
one — see the limitations section of the README.
