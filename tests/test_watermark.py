from seqwatch.watermark import WatermarkConfig, WatermarkTracker


def tracker(lateness=30, idle=60):
    return WatermarkTracker(WatermarkConfig(lateness, idle))


def test_watermark_is_max_event_time_minus_lateness_per_host():
    t = tracker()
    assert t.watermark("a") is None
    t.observe("a", 100, 100)
    t.observe("a", 90, 101)  # an older event does not move the maximum
    t.observe("b", 500, 102)
    assert t.watermark("a") == 70
    assert t.watermark("b") == 470
    assert t.max_event_time("a") == 100


def test_idle_hosts_uses_a_strict_comparison_and_reports_each_host_once():
    t = tracker(lateness=30, idle=60)
    t.observe("a", 100, 100)
    t.observe("b", 100, 110)
    assert t.idle_hosts(160) == []  # 100 + 60 is not strictly before 160
    assert t.idle_hosts(161) == ["a"]
    t.mark_flushed("a")
    assert t.idle_hosts(500) == ["b"]
    t.mark_flushed("b")
    assert t.idle_hosts(900) == []


def test_idle_hosts_reports_a_host_once_when_events_share_an_arrival_time():
    t = tracker(lateness=30, idle=60)
    t.observe("a", 100, 100)
    t.observe("a", 90, 100)  # a backlog: same host, same arrival time, identical deadline entries
    t.observe("a", 95, 100)
    assert t.idle_hosts(161) == ["a"]


def test_new_arrival_resets_the_idle_deadline_and_flush_state():
    t = tracker(lateness=30, idle=60)
    t.observe("a", 100, 100)
    t.observe("a", 120, 150)  # last arrival moves to 150, so the first deadline is stale
    assert t.idle_hosts(161) == []
    assert t.idle_hosts(211) == ["a"]
    t.mark_flushed("a")
    assert t.watermark("a") == 120  # jumps to the maximum event time
    t.observe("a", 130, 300)
    assert t.watermark("a") == 120  # the flushed floor persists until the lateness mark passes it
    t.observe("a", 200, 301)
    assert t.watermark("a") == 170
    assert t.idle_hosts(362) == ["a"]


def test_lag_is_clock_minus_watermark():
    t = tracker(lateness=30, idle=60)
    t.observe("a", 100, 100)
    assert t.lag("a", 100) == 30
    assert t.lag("missing", 100) == 0
