"""Steps 1 and 2: read raw log text into structured events.

Step 1: split each line into time, level, service and message.
Step 2: attach stack-trace lines to the error line above them.

Five log formats are recognised. A line that fits none of them is kept as a
plain event with no time, so nothing is ever thrown away.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Optional

MAX_LINE_CHARS = 2000   # one absurdly long line must not blow up memory
MAX_EXTRA_LINES = 60    # cap on stack-trace lines kept per event


@dataclass
class LogEvent:
    line_no: int
    ts: Optional[datetime]
    level: str                # DEBUG | INFO | WARN | ERROR | CRITICAL
    service: str
    message: str
    extra: List[str] = field(default_factory=list)  # stack trace / continuation lines
    exception: str = ""       # last line of a Python traceback, e.g. "KeyError: 'currency'"


# ---- one regular expression per log format ----------------------------------

# 2026-12-02 10:14:02,000 ERROR [payments-api] db timeout after 30s
APP_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})(?:[,.]\d{1,6})?Z?\s+"
    r"(DEBUG|INFO|WARN|WARNING|ERROR|CRITICAL|FATAL)\s+(?:\[([^\]]+)\]\s+)?(.*)$"
)
# 2026-12-10 03:12:43.000 UTC [812] PANIC:  could not write to file ...
POSTGRES_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2})(?:\.\d+)? [A-Z]{2,5} \[\d+\] "
    r"(LOG|INFO|NOTICE|WARNING|ERROR|FATAL|PANIC|STATEMENT|DETAIL|HINT|CONTEXT):\s+(.*)$"
)
# 2026/12/08 21:41:17 [error] 31#31: *9158 connect() failed (111: Connection refused) ...
NGINX_ERROR_RE = re.compile(
    r"^(\d{4})/(\d{2})/(\d{2}) (\d{2}:\d{2}:\d{2}) \[(\w+)\] \d+#\d+: (?:\*\d+ )?(.*)$"
)
# 203.0.113.199 - - [08/Dec/2026:21:30:00 +0000] "GET /api/search HTTP/1.1" 200 27012 ...
NGINX_ACCESS_RE = re.compile(
    r'^\S+ \S+ \S+ \[(\d{2})/(\w{3})/(\d{4}):(\d{2}:\d{2}:\d{2}) [+-]\d{4}\] '
    r'"(\S+) \S+[^"]*" (\d{3}) '
)
# Dec  8 21:41:17 app-01 kernel: [84211.5] Out of memory: Killed process 4121 (gunicorn)
SYSLOG_RE = re.compile(
    r"^([A-Z][a-z]{2}) +(\d{1,2}) (\d{2}:\d{2}:\d{2}) \S+ ([\w./-]+)(?:\[\d+\])?: (.*)$"
)
# ERROR: could not connect to redis     (console output with no timestamp)
BARE_LEVEL_RE = re.compile(r"^\[?(DEBUG|INFO|WARN|WARNING|ERROR|CRITICAL|FATAL)\]?[: ]\s*(.*)$")

MONTHS = {m: i + 1 for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}

# Different programs use different words for the same seriousness.
LEVEL_ALIASES = {
    "WARNING": "WARN", "FATAL": "CRITICAL", "PANIC": "CRITICAL",
    "LOG": "INFO", "NOTICE": "INFO",
    # nginx error-log levels
    "EMERG": "CRITICAL", "ALERT": "CRITICAL", "CRIT": "CRITICAL",
}
POSTGRES_CONTINUATION = {"STATEMENT", "DETAIL", "HINT", "CONTEXT"}

# For lines that carry no level at all (syslog, plain console output) we guess.
CRITICAL_WORDS = re.compile(r"out of memory|oom-killer|killed process|kernel panic|segfault", re.I)
ERROR_WORDS = re.compile(
    r"\b(errors?|failed|failure|fatal|exception|refused|denied|code=killed)\b", re.I)
WARN_WORDS = re.compile(r"\bwarn(ing)?\b", re.I)

# Syslog lines have no year; it is filled in after parsing. 1904 is a leap
# year, so "Feb 29" still parses.
SYSLOG_PLACEHOLDER_YEAR = 1904


def normalise_level(level: str) -> str:
    level = level.upper()
    return LEVEL_ALIASES.get(level, level)


def guess_level(text: str) -> str:
    if CRITICAL_WORDS.search(text):
        return "CRITICAL"
    if ERROR_WORDS.search(text):
        return "ERROR"
    if WARN_WORDS.search(text):
        return "WARN"
    return "INFO"


def _dt(date: str, time: str) -> datetime:
    return datetime.strptime(f"{date} {time}", "%Y-%m-%d %H:%M:%S")


def _parse_timestamped(line: str, line_no: int) -> Optional[LogEvent]:
    """Try each known format. Returns None when the line fits none of them."""
    m = APP_RE.match(line)
    if m:
        date, time, level, service, msg = m.groups()
        return LogEvent(line_no, _dt(date, time), normalise_level(level), service or "", msg)

    m = POSTGRES_RE.match(line)
    if m:
        date, time, level, msg = m.groups()
        # STATEMENT/DETAIL lines are marked so parse_logs can attach them.
        return LogEvent(line_no, _dt(date, time),
                        level if level in POSTGRES_CONTINUATION else normalise_level(level),
                        "postgres", msg)

    m = NGINX_ERROR_RE.match(line)
    if m:
        y, mo, d, time, level, msg = m.groups()
        # Everything after ", client:" differs per request; the part before it
        # is the actual error.
        msg = msg.split(", client:")[0]
        level = normalise_level(level)
        if level not in ("DEBUG", "INFO", "WARN", "ERROR", "CRITICAL"):
            level = "INFO"
        return LogEvent(line_no, _dt(f"{y}-{mo}-{d}", time), level, "nginx", msg)

    m = NGINX_ACCESS_RE.match(line)
    if m:
        d, mon, y, time, method, status = m.groups()
        if mon not in MONTHS:
            return None
        code = int(status)
        level = "ERROR" if code >= 500 else "WARN" if code >= 400 else "INFO"
        # Grouped by status code: in an access log the status is the signal.
        return LogEvent(line_no, _dt(f"{y}-{MONTHS[mon]:02d}-{d}", time), level, "nginx",
                        f"{method} request -> HTTP {status}")

    m = SYSLOG_RE.match(line)
    if m and m.group(1) in MONTHS:
        mon, d, time, proc, msg = m.groups()
        ts = _dt(f"{SYSLOG_PLACEHOLDER_YEAR}-{MONTHS[mon]:02d}-{int(d):02d}", time)
        return LogEvent(line_no, ts, guess_level(msg), proc, msg)

    return None


def parse_logs(text: str) -> List[LogEvent]:
    events: List[LogEvent] = []
    in_traceback = False

    for line_no, raw in enumerate(text.splitlines(), start=1):
        line = raw.rstrip()[:MAX_LINE_CHARS]
        if not line.strip():
            continue
        last = events[-1] if events else None

        event = _parse_timestamped(line, line_no)
        if event is not None:
            in_traceback = False
            if event.level in POSTGRES_CONTINUATION and last is not None:
                _attach(last, f"{event.level}: {event.message}")
                continue
            if event.level in POSTGRES_CONTINUATION:
                event.level = "INFO"
            events.append(event)
            continue

        # --- no timestamp from here on ---

        if in_traceback and last is not None:
            _attach(last, line)
            if not line[0].isspace():
                # The first non-indented line ends the traceback: it names the error.
                last.exception = line.strip()
                in_traceback = False
            continue

        if line.startswith("Traceback (most recent call last)"):
            if last is None:
                last = LogEvent(line_no, None, "ERROR", "", "Python traceback")
                events.append(last)
            _attach(last, line)
            in_traceback = True
            continue

        if line[0].isspace() and last is not None:
            _attach(last, line)  # an indented line continues the event above
            continue

        m = BARE_LEVEL_RE.match(line)
        if m:
            events.append(LogEvent(line_no, None, normalise_level(m.group(1)), "", m.group(2)))
        else:
            events.append(LogEvent(line_no, None, guess_level(line), "", line.strip()))

    _fix_syslog_years(events)
    return events


def _attach(event: LogEvent, line: str) -> None:
    if len(event.extra) < MAX_EXTRA_LINES:
        event.extra.append(line)


def _fix_syslog_years(events: List[LogEvent]) -> None:
    """Syslog lines carry no year. Borrow it from another line in the same
    file, or fall back to the current year."""
    known = next((e.ts.year for e in events
                  if e.ts and e.ts.year != SYSLOG_PLACEHOLDER_YEAR), datetime.now().year)
    for e in events:
        if e.ts and e.ts.year == SYSLOG_PLACEHOLDER_YEAR:
            try:
                e.ts = e.ts.replace(year=known)
            except ValueError:  # Feb 29 in a year that is not a leap year
                e.ts = None
