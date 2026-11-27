"""The telemetry event model and its JSON Lines form."""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

HOST_FIELD = "host.id"
_META = ("event_id", "event_time", "arrival_time")


@dataclass(frozen=True, slots=True)
class Event:
    """One telemetry record.

    ``event_time`` is when the thing happened on the endpoint, ``arrival_time`` when the SIEM
    received it (both integer seconds). ``fields`` holds flat, dotted ECS-style keys such as
    ``process.name``; it must contain ``host.id``. ``event_id`` is unique and breaks ties between
    events with the same ``event_time``. ``arrival_time`` must not precede ``event_time``
    (clock skew is rejected rather than silently falling outside the lateness guarantee).
    """

    event_id: int
    event_time: int
    arrival_time: int
    fields: Mapping[str, Any]

    def __post_init__(self) -> None:
        if HOST_FIELD not in self.fields:
            raise ValueError(f"event {self.event_id} has no {HOST_FIELD}")
        if self.arrival_time < self.event_time:
            raise ValueError(
                f"event {self.event_id} arrives ({self.arrival_time}) before it happened "
                f"({self.event_time}); the lateness guarantee assumes arrival_time >= event_time"
            )

    @property
    def host(self) -> str:
        return str(self.fields[HOST_FIELD])

    @property
    def order_key(self) -> tuple[int, int]:
        return (self.event_time, self.event_id)

    def to_json(self) -> str:
        record: dict[str, Any] = {
            "event_id": self.event_id,
            "event_time": self.event_time,
            "arrival_time": self.arrival_time,
        }
        record.update(self.fields)
        return json.dumps(record, separators=(",", ":"))

    @classmethod
    def from_json(cls, line: str) -> Event:
        record = json.loads(line)
        missing = [key for key in _META if key not in record]
        if missing:
            raise ValueError(f"event record lacks {', '.join(missing)}")
        fields = {key: value for key, value in record.items() if key not in _META}
        return cls(record["event_id"], record["event_time"], record["arrival_time"], fields)


def read_events(path: Path) -> Iterator[Event]:
    """Yield events from a JSON Lines file in file order."""
    with path.open(encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                yield Event.from_json(line)
            except (ValueError, TypeError) as error:
                raise ValueError(f"{path}:{number}: {error}") from error


def write_events(path: Path, events: Iterable[Event]) -> int:
    """Write events as JSON Lines and return how many were written."""
    count = 0
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for event in events:
            handle.write(event.to_json() + "\n")
            count += 1
    return count
