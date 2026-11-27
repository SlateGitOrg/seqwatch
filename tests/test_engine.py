import pytest

from helpers import PARENT_CHILD, ev, rules_of
from seqwatch.engine import REASON_IDLE, REASON_WATERMARK, Engine, percentile, run_stream
from seqwatch.watermark import ConfigError, WatermarkConfig


def engine(lateness=60, idle=None):
    cfg = WatermarkConfig(lateness, lateness if idle is None else idle)
    return Engine(rules_of(PARENT_CHILD), cfg)


def test_config_rejects_idle_timeout_shorter_than_lateness():
    with pytest.raises(ConfigError, match=r"idle timeout \(10s\) must be at least the lateness"):
        WatermarkConfig(lateness=30, idle_timeout=10)
    with pytest.raises(ConfigError, match="negative"):
        WatermarkConfig(lateness=-1, idle_timeout=5)
    assert WatermarkConfig(30, 30).idle_timeout == 30


def test_event_older_than_released_events_goes_to_late_output_with_how_late():
    e = engine(lateness=10, idle=1000)
    e.ingest(ev(1, 100, arrival=100, kind="x"))
    e.ingest(ev(2, 200, arrival=200, kind="x"))  # watermark 190 releases event 1
    e.ingest(ev(3, 50, arrival=201, kind="x"))
    e.flush()
    assert [(x.event_id, x.host, x.late_by, x.reason) for x in e.late_events] == [
        (3, "h1", 50, REASON_WATERMARK)
    ]
    assert e.late_events[0].event_time == 50
    assert e.late_events[0].arrival_time == 201


def test_equal_event_time_with_smaller_event_id_is_late_by_zero():
    e = engine(lateness=10, idle=1000)
    e.ingest(ev(5, 100, arrival=100, kind="x"))
    e.ingest(ev(9, 200, arrival=200, kind="x"))  # releases event 5
    e.ingest(ev(2, 100, arrival=201, kind="x"))  # same event time, smaller id: sorts before 5
    e.flush()
    assert [(x.event_id, x.late_by, x.reason) for x in e.late_events] == [(2, 0, REASON_WATERMARK)]


def test_event_inside_the_bound_is_reordered_not_late():
    e = engine(lateness=100, idle=1000)
    e.ingest(ev(1, 100, arrival=100, kind="parent", pid=1))
    e.ingest(ev(3, 300, arrival=300, kind="x"))  # watermark 200 releases event 1
    e.ingest(ev(2, 150, arrival=301, kind="child", ppid=1))  # behind event 3 but not released
    e.flush()
    assert e.late_events == []
    assert [a.event_ids for a in e.alerts] == [(1, 2)]


def test_late_event_never_creates_an_alert():
    e = engine(lateness=10, idle=1000)
    e.ingest(ev(1, 100, arrival=100, kind="parent", pid=1))
    e.ingest(ev(3, 300, arrival=300, kind="x"))
    e.ingest(ev(4, 400, arrival=400, kind="x"))  # releases event 3 (300), the child is now late
    e.ingest(ev(2, 105, arrival=401, kind="child", ppid=1))
    e.flush()
    assert e.alerts == []
    assert [x.event_id for x in e.late_events] == [2]


def test_watermarks_are_per_host():
    e = engine(lateness=10, idle=200_000)
    e.ingest(ev(1, 100, "slow", arrival=100, kind="x"))
    e.ingest(ev(2, 100_000, "fast", arrival=100_000, kind="x"))  # must not advance host "slow"
    e.ingest(ev(3, 95, "slow", arrival=100_001, kind="x"))
    e.flush()
    assert e.late_events == []


def test_idle_flush_releases_a_silent_hosts_buffer_after_the_idle_timeout():
    e = engine(lateness=60, idle=120)
    e.ingest(ev(1, 100, "quiet", arrival=100, kind="parent", pid=1))
    e.ingest(ev(2, 101, "quiet", arrival=101, kind="child", ppid=1))
    assert e.buffered_events == 2 and e.alerts == []
    e.ingest(ev(3, 220, "busy", arrival=221, kind="x"))  # 221 is not past 101 + 120 = 221
    assert e.alerts == []
    e.ingest(ev(4, 222, "busy", arrival=222, kind="x"))  # clock 222 > 221
    assert [a.event_ids for a in e.alerts] == [(1, 2)]
    assert e.buffered_events == 2  # only the busy host's events are still waiting


def test_idle_flush_then_old_event_is_reported_late_with_idle_reason():
    e = engine(lateness=10, idle=10)
    e.ingest(ev(1, 100, "h", arrival=100, kind="x"))
    e.ingest(ev(2, 500, "other", arrival=500, kind="x"))  # clock passes 110: h flushed
    e.ingest(ev(3, 90, "h", arrival=501, kind="x"))
    assert [(x.event_id, x.reason) for x in e.late_events] == [(3, REASON_IDLE)]


def test_flush_releases_everything_and_empties_all_state():
    e = engine(lateness=1000)
    e.ingest(ev(1, 100, arrival=100, kind="parent", pid=1))
    e.ingest(ev(2, 110, arrival=110, kind="parent", pid=2))
    assert e.buffered_events == 2
    e.flush()
    assert e.buffered_events == 0
    assert e.partial_matches == 0
    with pytest.raises(RuntimeError, match="flushed"):
        e.ingest(ev(3, 120, arrival=120, kind="x"))


def test_ingest_requires_arrival_order():
    e = engine()
    e.ingest(ev(1, 10, arrival=50, kind="x"))
    with pytest.raises(ValueError, match="arrival order"):
        e.ingest(ev(2, 11, arrival=49, kind="x"))


def test_counters_track_peak_buffer_partials_and_lag():
    e = engine(lateness=100)
    for i in range(1, 6):
        e.ingest(ev(i, i * 10, arrival=i * 10, kind="parent", pid=i))
    assert e.buffered_events == 5
    e.flush()
    s = e.stats()
    assert (s.events, s.alerts, s.late_events) == (5, 0, 0)
    assert s.max_buffered_events == 5
    assert s.max_partial_matches == 5
    # lag = clock - (max event time - lateness) = 100 for every event
    assert s.watermark_lag_p50 == 100 and s.watermark_lag_p99 == 100


def test_percentile_is_nearest_rank():
    values = list(range(1, 101))
    assert percentile(values, 50) == 50
    assert percentile(values, 99) == 99
    assert percentile([7], 99) == 7
    assert percentile([], 50) == 0


def test_alert_order_is_completion_time_then_rule_then_by_key():
    events = [
        ev(1, 0, "b", kind="parent", pid=1),
        ev(2, 1, "a", kind="parent", pid=1),
        ev(3, 5, "b", kind="child", ppid=1),
        ev(4, 5, "a", kind="child", ppid=1),
    ]
    out = run_stream(rules_of(PARENT_CHILD), WatermarkConfig(0, 0), events)
    assert [(a.host, a.completion_time) for a in out.alerts] == [("a", 5), ("b", 5)]
    assert out.alerts[0].alert_id == "spawn:2-4"
