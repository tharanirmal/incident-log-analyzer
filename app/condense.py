"""Steps 5 to 7: group, count, rank, and measure the saving.

Step 5: lines with the same pattern form one group, with a count and the
        first and last time it was seen.
Step 6: keep about 15 groups: the loudest problems, plus rare events that
        happened just before the trouble began.
Step 7: count errors per minute, and measure how much smaller the summary is
        than the raw logs.

Try it:  python3 -m app.condense samples/01_db_pool_exhaustion.log
"""
from __future__ import annotations

import json
import math
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple

from .parser import LogEvent, parse_logs
from .redact import redact, redact_and_template

# ---- tuning knobs (every number that shapes the result is named here) --------

TOP_N = 15                               # patterns sent to the AI
MAX_CHANGE_EVENTS = 5                    # of those, slots reserved for "what changed"
RARE_MAX_COUNT = 5                       # a pattern seen this few times is "rare"
LOOKBACK = timedelta(minutes=30)         # how far before the first error to look for changes
ONSET_MIN_SHARE = 0.05                   # ignore stray errors when finding the first error
LEADING_BOOST = 1.5                      # problems that began before the first error rank higher
MAX_TEXT = 200                           # characters kept per pattern / example
CHARS_PER_TOKEN = 4                      # rough rule of thumb for English text

SEVERITY = {"DEBUG": 0, "INFO": 1, "WARN": 2, "ERROR": 3, "CRITICAL": 4}
WEIGHT = {"DEBUG": 0.0, "INFO": 0.5, "WARN": 2.0, "ERROR": 4.0, "CRITICAL": 5.0}

# Words that suggest something was changed on purpose. Changes cause most
# incidents, and they are logged once, quietly, at INFO level.
CHANGE_WORDS = re.compile(
    r"deploy|release|rollout|roll(?:ed|ing) out|rollback|migrat|drop index|alter table|"
    r"config|reload|restart|upgrade|version|starting job|scheduler|cron|certificate|"
    r"expire|renew|retention|backup|feature flag|failover|scal(?:ed|ing)", re.I)


@dataclass
class Pattern:
    level: str
    service: str
    template: str
    example: str                          # the first real message, secrets hidden
    latest: str = ""                      # the most recent one
    count: int = 0
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    first_line: int = 0
    stack: List[str] = field(default_factory=list)
    change: bool = False                  # rare event shortly before the first error
    score: float = 0.0
    id: str = ""


# ---- Step 5: group and count -------------------------------------------------

def group_events(events: List[LogEvent]) -> Tuple[List[Pattern], Counter]:
    patterns: Dict[Tuple[str, str, str], Pattern] = {}
    hidden: Counter = Counter()           # how many secrets were hidden, by kind

    for e in events:
        safe, template = redact_and_template(e.message, hidden)
        key = (e.level, e.service, template)
        p = patterns.get(key)
        if p is None:
            p = Pattern(e.level, e.service, template[:MAX_TEXT], safe[:MAX_TEXT],
                        first_line=e.line_no)
            patterns[key] = p
        p.count += 1
        p.latest = safe[:MAX_TEXT]
        if e.ts is not None:
            if p.first_seen is None or e.ts < p.first_seen:
                p.first_seen = e.ts
            if p.last_seen is None or e.ts > p.last_seen:
                p.last_seen = e.ts
        if not p.stack and (e.extra or e.exception):
            p.stack = _short_stack(e, hidden)   # one copy per pattern is enough

    return list(patterns.values()), hidden


def _short_stack(event: LogEvent, hidden: Counter) -> List[str]:
    """Shrink a stack trace to the part a human reads first: the last two
    frames in our own code, and the final error line."""
    frames: List[str] = []
    lines = event.extra
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        if line.startswith('File "'):
            code = ""
            if i + 1 < len(lines) and not lines[i + 1].strip().startswith('File "'):
                code = lines[i + 1].strip()
                i += 1
            frames.append(f"{line} -> {code}" if code else line)
        i += 1

    if frames:
        ours = [f for f in frames if "site-packages" not in f and "/lib/python" not in f]
        out = (ours or frames)[-2:]
    else:
        out = [l.strip() for l in lines[:3]]   # not a traceback, e.g. a SQL statement
    if event.exception and event.exception not in out:
        out.append(event.exception)
    return [redact(line, hidden)[: MAX_TEXT * 2] for line in out]


# ---- Step 6: rank and select -------------------------------------------------

def find_onset(patterns: List[Pattern]) -> Optional[datetime]:
    """The moment the incident visibly began: the first occurrence of the
    earliest error pattern that is not just a stray one-off."""
    errors = [p for p in patterns if SEVERITY[p.level] >= SEVERITY["ERROR"] and p.first_seen]
    if not errors:
        return None
    floor = max(p.count for p in errors) * ONSET_MIN_SHARE
    return min(p.first_seen for p in errors if p.count >= floor)


def select_patterns(patterns: List[Pattern], onset: Optional[datetime],
                    top_n: int = TOP_N) -> List[Pattern]:
    chosen: List[Pattern] = []

    # (a) Rare events shortly before the first error: "what changed?"
    if onset:
        candidates = []
        for p in patterns:
            if (p.level in ("INFO", "WARN") and p.count <= RARE_MAX_COUNT
                    and p.first_seen and onset - LOOKBACK <= p.first_seen <= onset):
                closeness = 1 - (onset - p.first_seen) / LOOKBACK      # 0..1
                keyword = 2.0 if CHANGE_WORDS.search(p.template) else 0.0
                p.score = WEIGHT[p.level] + keyword + closeness
                if p.score >= 2.0:        # a change keyword, or a rare warning
                    candidates.append(p)
        candidates.sort(key=lambda p: -p.score)
        chosen = candidates[:MAX_CHANGE_EVENTS]
        for p in chosen:
            p.change = True

    # (b) The loudest problems: serious first, then frequent.
    loud = [p for p in patterns if SEVERITY[p.level] >= SEVERITY["WARN"] and not p.change]
    for p in loud:
        p.score = WEIGHT[p.level] * (1 + math.log10(p.count))
        if onset and p.first_seen and p.first_seen <= onset:
            p.score *= LEADING_BOOST
    loud.sort(key=lambda p: -p.score)
    chosen += loud[: max(0, top_n - len(chosen))]

    # Present in time order, so the table already reads like a story.
    chosen.sort(key=lambda p: (p.first_seen is None, p.first_seen or datetime.min, p.first_line))
    for i, p in enumerate(chosen, start=1):
        p.id = f"P{i}"
    return chosen


# ---- Step 7: errors per minute, and the size saving --------------------------

def errors_over_time(events: List[LogEvent], single_day: bool) -> List[List]:
    """[["10:14", 61], ["10:15", 118], ...]  Buckets grow for long logs so the
    list stays short."""
    stamped = [e.ts for e in events if e.ts and SEVERITY[e.level] >= SEVERITY["ERROR"]]
    if not stamped:
        return []
    span_minutes = (max(stamped) - min(stamped)).total_seconds() / 60
    step = 1 if span_minutes <= 60 else 5 if span_minutes <= 300 else 60
    buckets: Counter = Counter()
    for ts in stamped:
        buckets[ts.replace(minute=ts.minute - ts.minute % step, second=0, microsecond=0)] += 1
    fmt = "%H:%M" if single_day else "%m-%d %H:%M"
    return [[ts.strftime(fmt), n] for ts, n in sorted(buckets.items())]


def _fmt(ts: Optional[datetime], single_day: bool) -> Optional[str]:
    if ts is None:
        return None
    return ts.strftime("%H:%M:%S" if single_day else "%Y-%m-%d %H:%M:%S")


def _note(p: Pattern, onset: Optional[datetime]) -> str:
    if p.change:
        return "rare event shortly before the first error"
    if onset and p.first_seen and p.first_seen < onset:
        return "started before the first error"
    return ""


def condense(text: str, top_n: int = TOP_N) -> dict:
    """The whole cleaning pipeline: raw log text in, small summary out."""
    events = parse_logs(text)
    patterns, hidden = group_events(events)

    stamped = [e.ts for e in events if e.ts]
    start, end = (min(stamped), max(stamped)) if stamped else (None, None)
    single_day = bool(start and end and start.date() == end.date())

    levels = Counter(e.level for e in events)
    error_events = levels["ERROR"] + levels["CRITICAL"]

    onset = find_onset(patterns)
    kept = select_patterns(patterns, onset, top_n) if error_events else []

    if not events:
        status = "empty"
    elif not error_events:
        status = "no_errors"
    else:
        status = "incident"

    summary = {
        "status": status,
        "window": {
            "date": start.strftime("%Y-%m-%d") if single_day else None,
            "start": _fmt(start, single_day),
            "end": _fmt(end, single_day),
        },
        "first_error_at": _fmt(onset, single_day),
        "errors_over_time": errors_over_time(events, single_day),
        "patterns": [
            {
                "id": p.id,
                "level": p.level,
                "service": p.service,
                "pattern": p.template,
                "count": p.count,
                "first_seen": _fmt(p.first_seen, single_day),
                "last_seen": _fmt(p.last_seen, single_day),
                "example": p.example,
                # For warnings the newest example is kept too, so a trend such
                # as "disk 90%" -> "disk 99%" stays visible.
                "latest": p.latest if p.level == "WARN" and p.latest != p.example else "",
                "stack": p.stack,
                "note": _note(p, onset),
            }
            for p in kept
        ],
    }

    raw_chars = len(text)
    payload_chars = len(json.dumps(llm_payload(summary), separators=(",", ":")))
    summary["stats"] = {
        "lines": text.count("\n") + (1 if text and not text.endswith("\n") else 0),
        "events": len(events),
        "levels": dict(levels),
        "patterns_found": len(patterns),
        "patterns_kept": len(kept),
        "secrets_hidden": dict(hidden),
        "raw_chars": raw_chars,
        "summary_chars": payload_chars,
        # Estimates only: the real token count depends on the AI model.
        "raw_tokens_est": raw_chars // CHARS_PER_TOKEN,
        "summary_tokens_est": payload_chars // CHARS_PER_TOKEN,
        "reduction_pct": round(100 * (1 - payload_chars / raw_chars), 1) if raw_chars else 0.0,
    }
    return summary


def llm_payload(summary: dict) -> dict:
    """Exactly what is sent to the AI: the summary without the statistics,
    and without empty fields (every character costs tokens)."""
    def compact(p: dict) -> dict:
        return {k: v for k, v in p.items() if v not in ("", [], None)}

    return {
        "window": compact(summary["window"]),
        "first_error_at": summary["first_error_at"],
        "errors_over_time": summary["errors_over_time"],
        "patterns": [compact(p) for p in summary["patterns"]],
    }


# ---- command line: show the summary for one file -----------------------------

def main(argv: List[str]) -> int:
    if len(argv) != 2:
        print("usage: python3 -m app.condense <logfile>")
        return 2
    with open(argv[1], encoding="utf-8", errors="replace") as f:
        summary = condense(f.read())

    s = summary["stats"]
    print(f"status: {summary['status']}   first error: {summary['first_error_at']}")
    print(f"{s['lines']} lines -> {s['patterns_found']} patterns -> {s['patterns_kept']} kept")
    print(f"~{s['raw_tokens_est']:,} tokens -> ~{s['summary_tokens_est']:,} tokens "
          f"({s['reduction_pct']}% smaller)   hidden: {s['secrets_hidden']}")
    print()
    for p in summary["patterns"]:
        print(f"{p['id']:>3} {p['level']:<8} x{p['count']:<5} {p['first_seen'] or '-':<9} "
              f"[{p['service']}] {p['pattern'][:90]}")
        if p["note"]:
            print(f"{'':>30}^ {p['note']}")
        for line in p["stack"]:
            print(f"{'':>30}| {line[:100]}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
