"""Per-host watermarks driven by an injected processing clock.

The processing clock is the arrival time of the event being ingested; the wall clock is never
read. A host's watermark is ``max event time seen on that host - lateness``. Because every rule
is partitioned by host, one host's watermark never needs to wait for another host, so a silent or
offline machine cannot hold back the rest.

Idle flush: when the clock passes a host's last arrival plus the idle timeout, the host's watermark
jumps to the maximum event time it has sent, so that its buffered events are released. The idle
timeout must be at least the lateness, otherwise a host could be flushed while events within the
lateness bound were still on their way.
"""

from __future__ import annotations

import heapq
from dataclasses import dataclass


class ConfigError(ValueError):
    """The lateness / idle-timeout configuration is invalid."""


@dataclass(frozen=True)
class WatermarkConfig:
    lateness: int
    idle_timeout: int

    def __post_init__(self) -> None:
        if self.lateness < 0:
            raise ConfigError(f"lateness must not be negative, got {self.lateness}s")
        if self.idle_timeout < self.lateness:
            raise ConfigError(
                f"idle timeout ({self.idle_timeout}s) must be at least the lateness "
                f"({self.lateness}s): a shorter timeout flushes hosts whose events are still "
                "inside the lateness bound"
            )


@dataclass(slots=True)
class _Host:
    max_event_time: int
    last_arrival: int
    floor: int | None = None
    flushed: bool = False


class WatermarkTracker:
    def __init__(self, config: WatermarkConfig) -> None:
        self.config = config
        self._hosts: dict[str, _Host] = {}
        self._deadlines: list[tuple[int, str]] = []

    def observe(self, host: str, event_time: int, arrival_time: int) -> None:
        """Record an ingested event for ``host``."""
        state = self._hosts.get(host)
        if state is None:
            state = self._hosts[host] = _Host(event_time, arrival_time)
        else:
            state.max_event_time = max(state.max_event_time, event_time)
            state.last_arrival = arrival_time
        state.flushed = False
        heapq.heappush(self._deadlines, (arrival_time + self.config.idle_timeout, host))

    def max_event_time(self, host: str) -> int | None:
        state = self._hosts.get(host)
        return None if state is None else state.max_event_time

    def watermark(self, host: str) -> int | None:
        """Event time below which the host's events are considered complete."""
        state = self._hosts.get(host)
        if state is None:
            return None
        mark = state.max_event_time - self.config.lateness
        return mark if state.floor is None else max(mark, state.floor)

    def idle_hosts(self, clock: int) -> list[str]:
        """Hosts whose last arrival plus idle timeout is strictly before ``clock``."""
        due: list[str] = []
        while self._deadlines and self._deadlines[0][0] < clock:
            deadline, host = heapq.heappop(self._deadlines)
            state = self._hosts[host]
            current = state.last_arrival + self.config.idle_timeout
            if deadline == current and not state.flushed and host not in due:
                due.append(host)
        return due

    def mark_flushed(self, host: str) -> None:
        """Advance the host's watermark to the maximum event time it has sent."""
        state = self._hosts[host]
        state.floor = state.max_event_time
        state.flushed = True

    def lag(self, host: str, clock: int) -> int:
        """How far the processing clock is ahead of the host's watermark."""
        mark = self.watermark(host)
        return 0 if mark is None else clock - mark
