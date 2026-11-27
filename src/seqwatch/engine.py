"""Streaming engine: per-host reorder buffers feeding per-rule state machines.

Events are ingested in arrival order. Each host has a heap keyed by (event_time, event_id). An
event is released to the state machines once its event time is strictly below the host's
watermark, so machines always see a host's events in (event_time, event_id) order. An event whose
key sorts before one already released for its host can no longer be ordered correctly; it goes to
the late output with the host, how late it was and why, and is never dropped silently.
"""

from __future__ import annotations

import heapq
import itertools
import math
from collections.abc import Iterable
from dataclasses import dataclass

from seqwatch.events import Event
from seqwatch.nfa import Alert, RuleMachine
from seqwatch.rules import Rule
from seqwatch.watermark import WatermarkConfig, WatermarkTracker

REASON_WATERMARK = "behind_watermark"
REASON_IDLE = "after_idle_flush"


@dataclass(frozen=True, slots=True)
class LateEvent:
    host: str
    event_id: int
    event_time: int
    arrival_time: int
    late_by: int
    reason: str


@dataclass(frozen=True)
class Stats:
    events: int
    alerts: int
    late_events: int
    max_buffered_events: int
    max_partial_matches: int
    watermark_lag_p50: int
    watermark_lag_p99: int


def percentile(sorted_values: list[int], pct: int) -> int:
    """Nearest-rank percentile of an ascending list (0 for an empty list)."""
    if not sorted_values:
        return 0
    rank = max(1, math.ceil(pct * len(sorted_values) / 100))
    return sorted_values[rank - 1]


class Engine:
    def __init__(self, rules: Iterable[Rule], config: WatermarkConfig) -> None:
        self.config = config
        self._machines = [RuleMachine(rule) for rule in rules]
        self._tracker = WatermarkTracker(config)
        self._buffers: dict[str, list[tuple[int, int, int, Event]]] = {}
        self._last_released: dict[str, tuple[int, int]] = {}
        self._reason: dict[str, str] = {}
        self._seq = itertools.count()
        self._clock: int | None = None
        self._closed = False
        self._alerts: list[Alert] = []
        self._late: list[LateEvent] = []
        self._events = 0
        self._buffered = 0
        self._max_buffered = 0
        self._max_partials = 0
        self._peak_buffer: dict[str, int] = {}
        self._lags: list[int] = []

    @property
    def alerts(self) -> list[Alert]:
        """Alerts so far, sorted by completion time, rule id, by-key and event ids."""
        return sorted(self._alerts, key=lambda a: a.sort_key)

    @property
    def late_events(self) -> list[LateEvent]:
        return list(self._late)

    @property
    def buffered_events(self) -> int:
        return self._buffered

    @property
    def partial_matches(self) -> int:
        return sum(machine.size for machine in self._machines)

    @property
    def peak_buffer_by_host(self) -> dict[str, int]:
        """Most events each host's reorder buffer ever held at once."""
        return dict(self._peak_buffer)

    @property
    def peak_partials_by_rule_host(self) -> dict[tuple[str, str], int]:
        """Most partial matches each (rule id, host) ever held at once."""
        return {
            (m.rule.id, host): peak for m in self._machines for host, peak in m.peak_by_host.items()
        }

    def stats(self) -> Stats:
        lags = sorted(self._lags)
        return Stats(
            events=self._events,
            alerts=len(self._alerts),
            late_events=len(self._late),
            max_buffered_events=self._max_buffered,
            max_partial_matches=self._max_partials,
            watermark_lag_p50=percentile(lags, 50),
            watermark_lag_p99=percentile(lags, 99),
        )

    def ingest(self, event: Event) -> None:
        if self._closed:
            raise RuntimeError("engine is flushed; create a new one")
        if self._clock is not None and event.arrival_time < self._clock:
            raise ValueError(
                f"event {event.event_id} arrives at {event.arrival_time}, before the "
                f"processing clock {self._clock}: ingest events in arrival order"
            )
        self._clock = event.arrival_time
        self._events += 1
        for host in self._tracker.idle_hosts(self._clock):
            self._release(host, everything=True, reason=REASON_IDLE)
            self._tracker.mark_flushed(host)
            self._reason[host] = REASON_IDLE
        host = event.host
        released = self._last_released.get(host)
        self._tracker.observe(host, event.event_time, event.arrival_time)
        if released is not None and event.order_key < released:
            self._late.append(
                LateEvent(
                    host,
                    event.event_id,
                    event.event_time,
                    event.arrival_time,
                    released[0] - event.event_time,
                    self._reason.get(host, REASON_WATERMARK),
                )
            )
        else:
            buffer = self._buffers.setdefault(host, [])
            heapq.heappush(buffer, (event.event_time, event.event_id, next(self._seq), event))
            self._buffered += 1
            self._max_buffered = max(self._max_buffered, self._buffered)
            if len(buffer) > self._peak_buffer.get(host, 0):
                self._peak_buffer[host] = len(buffer)
            self._release(host, everything=False, reason=REASON_WATERMARK)
        self._lags.append(self._tracker.lag(host, self._clock))

    def flush(self) -> None:
        """End of stream: release everything still buffered, then drop all partial matches."""
        for host in sorted(self._buffers):
            self._release(host, everything=True, reason=REASON_WATERMARK)
        for machine in self._machines:
            machine.close()
        self._closed = True

    def _release(self, host: str, *, everything: bool, reason: str) -> None:
        buffer = self._buffers.get(host)
        if not buffer:
            return
        mark = None if everything else self._tracker.watermark(host)
        while buffer and (everything or buffer[0][0] < mark):
            event = heapq.heappop(buffer)[3]
            self._buffered -= 1
            self._last_released[host] = event.order_key
            self._reason[host] = reason
            for machine in self._machines:
                self._alerts.extend(machine.process(event))
            self._max_partials = max(self._max_partials, self.partial_matches)


def run_stream(rules: Iterable[Rule], config: WatermarkConfig, events: Iterable[Event]) -> Engine:
    """Ingest events in the given (arrival) order, flush, and return the finished engine."""
    engine = Engine(rules, config)
    for event in events:
        engine.ingest(event)
    engine.flush()
    return engine
