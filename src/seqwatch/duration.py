"""Parsing and formatting of durations such as ``90s``, ``30m`` and ``3h``."""

from __future__ import annotations

import re

_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
_PATTERN = re.compile(r"\s*(\d+)\s*([smhd]?)\s*")


def parse_duration(value: object) -> int:
    """Return whole seconds for ``10m``, ``90s``, ``2h``, ``1d`` or a plain non-negative integer."""
    if isinstance(value, bool):
        raise ValueError(f"not a duration: {value!r}")
    if isinstance(value, int):
        if value < 0:
            raise ValueError(f"duration must not be negative: {value}")
        return value
    if isinstance(value, str):
        match = _PATTERN.fullmatch(value)
        if match:
            return int(match.group(1)) * _UNITS[match.group(2) or "s"]
    raise ValueError(f"not a duration: {value!r} (use for example 90s, 30m, 3h)")


def format_duration(seconds: int) -> str:
    """Format seconds with the largest unit that divides them exactly."""
    if seconds == 0:
        return "0s"
    for unit in ("d", "h", "m"):
        size = _UNITS[unit]
        if seconds % size == 0:
            return f"{seconds // size}{unit}"
    return f"{seconds}s"
