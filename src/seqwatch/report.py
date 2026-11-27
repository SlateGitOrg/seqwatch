"""Plain-text rendering of alerts, late events and stats."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from datetime import UTC, datetime

from seqwatch.duration import format_duration
from seqwatch.engine import LateEvent, Stats
from seqwatch.nfa import Alert


def format_time(seconds: int) -> str:
    return datetime.fromtimestamp(seconds, UTC).strftime("%Y-%m-%d %H:%M:%S")


def _table(header: Sequence[str], rows: Sequence[Sequence[str]]) -> str:
    widths = [max(len(str(row[i])) for row in [header, *rows]) for i in range(len(header))]
    lines = [
        "  ".join(str(cell).ljust(widths[i]) for i, cell in enumerate(row)).rstrip()
        for row in [header, *rows]
    ]
    return "\n".join(lines)


def alerts_table(alerts: Sequence[Alert]) -> str:
    if not alerts:
        return "no alerts"
    rows = [
        (
            format_time(a.completion_time),
            a.rule_id,
            a.host,
            format_duration(a.completion_time - a.first_time),
            ",".join(str(i) for i in a.event_ids),
        )
        for a in alerts
    ]
    return _table(("COMPLETED (UTC)", "RULE", "HOST", "SPAN", "EVENT IDS"), rows)


def late_summary(late: Sequence[LateEvent]) -> str:
    if not late:
        return "late events: 0"
    per_host: dict[str, list[LateEvent]] = defaultdict(list)
    for event in late:
        per_host[event.host].append(event)
    rows = []
    for host in sorted(per_host):
        events = per_host[host]
        reasons = ",".join(sorted({e.reason for e in events}))
        worst = max(e.late_by for e in events)
        rows.append((host, str(len(events)), format_duration(worst), reasons))
    noun = "host" if len(per_host) == 1 else "hosts"
    head = f"late events: {len(late)} on {len(per_host)} {noun}"
    return head + "\n" + _table(("HOST", "LATE", "MAX LATE BY", "REASON"), rows)


def stats_block(stats: Stats) -> str:
    rows = [
        ("events processed", f"{stats.events}"),
        ("alerts", f"{stats.alerts}"),
        ("late events", f"{stats.late_events}"),
        ("max buffered events", f"{stats.max_buffered_events}"),
        ("max partial matches", f"{stats.max_partial_matches}"),
        ("watermark lag p50", f"{stats.watermark_lag_p50}s"),
        ("watermark lag p99", f"{stats.watermark_lag_p99}s"),
    ]
    width = max(len(name) for name, _ in rows)
    return "\n".join(f"{name.ljust(width)}  {value}" for name, value in rows)
