"""Hand-written micro-fixtures: one per semantic rule of the state machine."""

from helpers import (
    PARENT_CHILD,
    PARENT_CHILD_UNTIL,
    THREE_STEP,
    batch_ids,
    both,
    ev,
    rules_of,
    stream_ids,
)


def test_join_mismatch_gives_no_alert():
    events = [
        ev(1, 0, kind="parent", pid=1),
        ev(2, 5, kind="child", ppid=2),
    ]
    assert both(rules_of(PARENT_CHILD), events) == []


def test_matching_join_gives_one_alert_with_both_events():
    events = [ev(1, 0, kind="parent", pid=1), ev(2, 5, kind="child", ppid=1)]
    assert both(rules_of(PARENT_CHILD), events) == [(1, 2)]


def test_maxspan_exceeded_gives_no_alert():
    events = [ev(1, 0, kind="parent", pid=1), ev(2, 120, kind="child", ppid=1)]
    assert both(rules_of(PARENT_CHILD), events) == []


def test_until_cancels_the_pending_match():
    events = [
        ev(1, 0, kind="parent", pid=1),
        ev(2, 5, kind="exit"),
        ev(3, 10, kind="child", ppid=1),
    ]
    assert both(rules_of(PARENT_CHILD_UNTIL), events) == []


def test_without_the_until_event_the_same_chain_alerts():
    events = [ev(1, 0, kind="parent", pid=1), ev(3, 10, kind="child", ppid=1)]
    assert both(rules_of(PARENT_CHILD_UNTIL), events) == [(1, 3)]


def test_until_only_clears_the_same_host():
    events = [
        ev(1, 0, "h1", kind="parent", pid=1),
        ev(2, 5, "h2", kind="exit"),
        ev(3, 10, "h1", kind="child", ppid=1),
    ]
    assert both(rules_of(PARENT_CHILD_UNTIL), events) == [(1, 3)]


def test_two_overlapping_partial_matches_both_complete():
    events = [
        ev(1, 0, kind="parent", pid=1),
        ev(2, 1, kind="parent", pid=2),
        ev(3, 2, kind="child", ppid=1),
        ev(4, 3, kind="child", ppid=2),
    ]
    assert both(rules_of(PARENT_CHILD), events) == [(1, 3), (2, 4)]


def test_event_shared_by_two_candidate_sequences_alerts_once():
    # a(pid 1) is shared by two candidates: (a, b1) and (a, b2). Completing one of them
    # discards the other because they share event 1.
    events = [
        ev(1, 0, kind="a", pid=1),
        ev(2, 1, kind="b", ppid=1, pid=10),
        ev(3, 2, kind="b", ppid=1, pid=11),
        ev(4, 3, kind="c", ppid=10),
        ev(5, 4, kind="c", ppid=11),
    ]
    assert both(rules_of(THREE_STEP), events) == [(1, 2, 4)]


def test_equal_timestamps_are_ordered_by_event_id():
    rules = rules_of(PARENT_CHILD)
    parent_first = [ev(1, 5, kind="parent", pid=1), ev(2, 5, kind="child", ppid=1)]
    child_first = [ev(1, 5, kind="child", ppid=1), ev(2, 5, kind="parent", pid=1)]
    assert both(rules, parent_first) == [(1, 2)]
    assert both(rules, child_first) == []


def test_arrival_order_does_not_change_equal_timestamp_order():
    rules = rules_of(PARENT_CHILD)
    events = [
        ev(1, 5, kind="parent", pid=1, arrival=9),
        ev(2, 5, kind="child", ppid=1, arrival=7),
    ]
    assert stream_ids(rules, events, lateness=10) == [(1, 2)]


def test_same_rule_on_two_hosts_is_partitioned_by_host():
    events = [
        ev(1, 0, "h1", kind="parent", pid=1),
        ev(2, 1, "h2", kind="parent", pid=1),
        ev(3, 2, "h2", kind="child", ppid=1),
        ev(4, 3, "h1", kind="child", ppid=1),
        ev(5, 4, "h3", kind="child", ppid=1),
    ]
    assert both(rules_of(PARENT_CHILD), events) == [(2, 3), (1, 4)]


def test_expiry_boundary_exactly_maxspan_still_matches():
    rules = rules_of(PARENT_CHILD)
    at_limit = [ev(1, 0, kind="parent", pid=1), ev(2, 60, kind="child", ppid=1)]
    one_over = [ev(1, 0, kind="parent", pid=1), ev(2, 61, kind="child", ppid=1)]
    assert both(rules, at_limit) == [(1, 2)]
    assert both(rules, one_over) == []


def test_only_the_latest_partial_match_per_join_value_is_kept():
    events = [
        ev(1, 0, kind="parent", pid=1),
        ev(2, 10, kind="parent", pid=1),
        ev(3, 20, kind="child", ppid=1),
    ]
    assert both(rules_of(PARENT_CHILD), events) == [(2, 3)]


def test_a_completing_event_is_consumed_and_starts_nothing():
    text = """
rules:
  - id: twice
    by: [host.id]
    maxspan: 100s
    steps:
      - {id: first, where: {kind: x}}
      - {id: second, where: {kind: x}}
"""
    events = [ev(1, 0, kind="x"), ev(2, 1, kind="x"), ev(3, 2, kind="x")]
    # (1,2) completes and consumes event 2; event 3 then starts a fresh match that never ends.
    assert batch_ids(rules_of(text), events) == [(1, 2)]


def test_step_without_join_matches_regardless_of_fields():
    text = """
rules:
  - id: loose
    by: [host.id]
    maxspan: 100s
    steps:
      - {id: first, where: {kind: a}}
      - {id: second, where: {kind: b}}
"""
    events = [ev(1, 0, kind="a", pid=1), ev(2, 5, kind="b", pid=99)]
    assert both(rules_of(text), events) == [(1, 2)]


def test_by_key_with_extra_field_separates_users():
    text = """
rules:
  - id: per-user
    by: [host.id, user]
    maxspan: 100s
    until: {kind: exit}
    steps:
      - {id: first, where: {kind: a}}
      - {id: second, where: {kind: b}}
"""
    events = [
        ev(1, 0, kind="a", user="ann"),
        ev(2, 1, kind="exit", user="bob"),
        ev(3, 2, kind="b", user="bob"),
        ev(4, 3, kind="b", user="ann"),
    ]
    assert both(rules_of(text), events) == [(1, 4)]
