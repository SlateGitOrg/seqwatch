"""Property: alerts depend on event time alone, for any arrival order within the bound."""

from hypothesis import given, settings
from hypothesis import strategies as st

from helpers import rules_of
from seqwatch.batch import evaluate
from seqwatch.engine import run_stream
from seqwatch.events import Event
from seqwatch.watermark import WatermarkConfig

RULES = rules_of(
    """
rules:
  - id: three
    by: [host.id]
    maxspan: 25s
    until: {kind: x}
    steps:
      - {id: a, where: {kind: a}}
      - id: b
        where: {kind: b}
        join: {field: ppid, step: a, step_field: pid}
      - id: c
        where: {kind: c}
        join: {field: ppid, step: b, step_field: pid}
  - id: loose
    by: [host.id]
    maxspan: 15s
    steps:
      - {id: a, where: {kind: a}}
      - {id: c, where: {kind: c}}
"""
)

row = st.tuples(
    st.sampled_from(["h1", "h2"]),
    st.integers(0, 120),
    st.sampled_from(["a", "b", "c", "x"]),
    st.integers(1, 3),
    st.integers(1, 3),
)


@st.composite
def bounded_streams(draw):
    lateness = draw(st.integers(0, 40))
    idle = lateness + draw(st.integers(0, 40))
    rows = draw(st.lists(row, min_size=1, max_size=45))
    delays = draw(st.lists(st.integers(0, lateness), min_size=len(rows), max_size=len(rows)))
    ids = draw(st.permutations(range(len(rows))))
    tie = draw(st.permutations(range(len(rows))))
    events = [
        Event(ids[i], t, t + delays[i], {"host.id": h, "kind": k, "pid": p, "ppid": q})
        for i, (h, t, k, p, q) in enumerate(rows)
    ]
    arrival_order = sorted(range(len(rows)), key=lambda i: (events[i].arrival_time, tie[i]))
    return lateness, idle, events, [events[i] for i in arrival_order]


@given(bounded_streams())
@settings(max_examples=300, deadline=None, derandomize=True)
def test_streaming_equals_oracle_and_nothing_is_late_within_the_bound(case):
    lateness, idle, events, stream = case
    engine = run_stream(RULES, WatermarkConfig(lateness, idle), stream)
    assert engine.late_events == []
    assert engine.alerts == evaluate(RULES, events).alerts
    assert engine.buffered_events == 0 and engine.partial_matches == 0


@st.composite
def unbounded_streams(draw):
    rows = draw(st.lists(row, min_size=1, max_size=45))
    delays = draw(st.lists(st.integers(0, 200), min_size=len(rows), max_size=len(rows)))
    events = [
        Event(i, t, t + delays[i], {"host.id": h, "kind": k, "pid": p, "ppid": q})
        for i, (h, t, k, p, q) in enumerate(rows)
    ]
    lateness = draw(st.integers(0, 40))
    return (
        lateness,
        lateness + draw(st.integers(0, 40)),
        sorted(events, key=lambda e: e.arrival_time),
    )


@given(unbounded_streams())
@settings(max_examples=300, deadline=None, derandomize=True)
def test_with_arbitrary_delays_alerts_equal_the_oracle_on_the_events_not_reported_late(case):
    lateness, idle, stream = case
    engine = run_stream(RULES, WatermarkConfig(lateness, idle), stream)
    late_ids = {x.event_id for x in engine.late_events}
    kept = [e for e in stream if e.event_id not in late_ids]
    assert engine.alerts == evaluate(RULES, kept).alerts
    assert engine.stats().events == len(stream)
