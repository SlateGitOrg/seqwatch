"""Reference evaluator: sort every event by event time and run the same state machines.

It is the oracle the streaming engine is tested against.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from seqwatch.events import Event
from seqwatch.nfa import Alert, RuleMachine
from seqwatch.rules import Rule


@dataclass(frozen=True)
class BatchResult:
    alerts: list[Alert]
    max_partial_matches: int


def evaluate(rules: Iterable[Rule], events: Iterable[Event]) -> BatchResult:
    machines = [RuleMachine(rule) for rule in rules]
    alerts: list[Alert] = []
    peak = 0
    for event in sorted(events, key=lambda e: e.order_key):
        for machine in machines:
            alerts.extend(machine.process(event))
        peak = max(peak, sum(m.size for m in machines))
    for machine in machines:
        machine.close()
    alerts.sort(key=lambda a: a.sort_key)
    return BatchResult(alerts, peak)
