"""Shared builders for tests."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from seqwatch.batch import evaluate
from seqwatch.engine import run_stream
from seqwatch.events import Event
from seqwatch.rules import Rule, parse_rules
from seqwatch.watermark import WatermarkConfig

PARENT_CHILD = """
rules:
  - id: spawn
    by: [host.id]
    maxspan: 60s
    steps:
      - id: parent
        where: {kind: parent}
      - id: child
        where: {kind: child}
        join: {field: ppid, step: parent, step_field: pid}
"""

PARENT_CHILD_UNTIL = PARENT_CHILD.replace(
    "    maxspan: 60s\n", "    maxspan: 60s\n    until: {kind: exit}\n"
)

THREE_STEP = """
rules:
  - id: chain3
    by: [host.id]
    maxspan: 100s
    steps:
      - id: a
        where: {kind: a}
      - id: b
        where: {kind: b}
        join: {field: ppid, step: a, step_field: pid}
      - id: c
        where: {kind: c}
        join: {field: ppid, step: b, step_field: pid}
"""


def ev(
    event_id: int, time: int, host: str = "h1", arrival: int | None = None, **fields: Any
) -> Event:
    record = {"host.id": host, **fields}
    return Event(event_id, time, time if arrival is None else arrival, record)


def rules_of(text: str) -> list[Rule]:
    return parse_rules(text)


def batch_ids(rules: list[Rule], events: Iterable[Event]) -> list[tuple[int, ...]]:
    return [a.event_ids for a in evaluate(rules, events).alerts]


def stream_ids(
    rules: list[Rule], events: Iterable[Event], lateness: int = 0
) -> list[tuple[int, ...]]:
    """Alerts from the streaming engine; events are ingested in arrival order."""
    ordered = sorted(events, key=lambda e: (e.arrival_time, e.event_id))
    engine = run_stream(rules, WatermarkConfig(lateness, lateness), ordered)
    assert engine.late_events == []
    return [a.event_ids for a in engine.alerts]


def both(rules: list[Rule], events: list[Event]) -> list[tuple[int, ...]]:
    """Alert event ids from the oracle, asserting the streaming engine agrees."""
    expected = batch_ids(rules, events)
    assert stream_ids(rules, events) == expected
    return expected
