"""Sequence state machine for one rule.

Semantics (events must be fed in (event_time, event_id) order, per host):

* A partial match is the tuple of events that matched steps 1..k. Partial matches are keyed by
  (by-key, k, join value); the join value is whatever the *next* step's ``join`` needs from the
  events so far (``()`` when the next step has no join). Only the latest partial match per key is
  kept, which bounds state.
* An event is tried against steps from last to first, so one event never advances a match twice.
* An event that completes the last step emits exactly one alert, is consumed (it starts nothing
  else) and discards every partial match that shares any of the alert's events.
* A partial match expires once ``event_time - first_event_time > maxspan``; a gap of exactly
  ``maxspan`` still matches.
* An event matching ``until`` clears every partial match of its by-key and is otherwise ignored.
* ``close`` drops all state at the end of the stream.
"""

from __future__ import annotations

from collections.abc import Hashable
from dataclasses import dataclass
from typing import Any

from seqwatch.events import HOST_FIELD, Event
from seqwatch.rules import NO_JOIN, Join, Rule, normalise


@dataclass(frozen=True, slots=True)
class Alert:
    rule_id: str
    host: str
    by: tuple[str, ...]
    event_ids: tuple[int, ...]
    first_time: int
    completion_time: int

    @property
    def alert_id(self) -> str:
        return f"{self.rule_id}:{'-'.join(str(i) for i in self.event_ids)}"

    @property
    def sort_key(self) -> tuple[int, str, tuple[str, ...], tuple[int, ...]]:
        return (self.completion_time, self.rule_id, self.by, self.event_ids)


@dataclass(slots=True)
class _Partial:
    events: tuple[Event, ...]
    first_time: int


_Key = tuple[Hashable, int, Hashable]


def _join_value(source: Event, join: Join | None, field: str | None = None) -> Any:
    """Join value read from ``source``; ``NO_JOIN`` when there is no join, None when missing."""
    if join is None:
        return NO_JOIN
    value = source.fields.get(field if field is not None else join.field)
    return None if value is None else (normalise(value),)


class RuleMachine:
    """Runs one rule's state machine over events in order."""

    def __init__(self, rule: Rule) -> None:
        self.rule = rule
        self._stores: dict[str, dict[_Key, _Partial]] = {}
        self.size = 0
        self.peak_by_host: dict[str, int] = {}

    def _by_key(self, event: Event) -> tuple[str, ...] | None:
        values = []
        for name in self.rule.by:
            value = event.fields.get(name)
            if value is None:
                return None
            values.append(str(normalise(value)) if name != HOST_FIELD else event.host)
        return tuple(values)

    def _put(self, host: str, key: _Key, partial: _Partial) -> None:
        store = self._stores.setdefault(host, {})
        if key not in store:
            self.size += 1
        store[key] = partial
        if len(store) > self.peak_by_host.get(host, 0):
            self.peak_by_host[host] = len(store)

    def _remove(self, store: dict[_Key, _Partial], keys: list[_Key]) -> None:
        for key in keys:
            del store[key]
        self.size -= len(keys)

    def expire(self, host: str, now: int) -> None:
        """Drop the host's partial matches whose first event is more than maxspan before now."""
        store = self._stores.get(host)
        if store:
            limit = self.rule.maxspan
            stale = [key for key, p in store.items() if now - p.first_time > limit]
            self._remove(store, stale)

    def close(self) -> None:
        self._stores.clear()
        self.size = 0

    def process(self, event: Event) -> list[Alert]:
        rule = self.rule
        by = self._by_key(event)
        if by is None:
            return []
        host = event.host
        self.expire(host, event.event_time)
        store = self._stores.get(host)
        fields = event.fields
        if rule.until is not None and rule.until.matches(fields):
            if store:
                self._remove(store, [key for key in store if key[0] == by])
            return []
        steps = rule.steps
        last = len(steps) - 1
        for k in range(last, -1, -1):
            step = steps[k]
            if not step.where.matches(fields):
                continue
            if k == 0:
                chain = (event,)
            else:
                value = _join_value(event, step.join)
                partial = store.get((by, k, value)) if store and value is not None else None
                if partial is None:
                    continue
                chain = (*partial.events, event)
            if k == last:
                self._discard_sharing(host, {e.event_id for e in chain})
                return [
                    Alert(
                        rule.id,
                        host,
                        by,
                        tuple(e.event_id for e in chain),
                        chain[0].event_time,
                        event.event_time,
                    )
                ]
            nxt = steps[k + 1].join
            carried = (
                NO_JOIN if nxt is None else _join_value(chain[nxt.step_index], nxt, nxt.step_field)
            )
            if carried is None:
                continue
            self._put(host, (by, k + 1, carried), _Partial(chain, chain[0].event_time))
            store = self._stores[host]
        return []

    def _discard_sharing(self, host: str, ids: set[int]) -> None:
        store = self._stores.get(host)
        if store:
            doomed = [k for k, p in store.items() if any(e.event_id in ids for e in p.events)]
            self._remove(store, doomed)
