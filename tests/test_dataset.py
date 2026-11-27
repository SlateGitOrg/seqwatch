"""Acceptance tests on the seeded data set (seed 23: 50 hosts, 6 hours, about 60,000 events)."""

import hashlib
from collections import defaultdict

import pytest

from seqwatch.batch import evaluate
from seqwatch.engine import run_stream
from seqwatch.gen import BASE_TIME, OFFLINE_HOSTS, generate
from seqwatch.nfa import RuleMachine
from seqwatch.rules import default_rules
from seqwatch.watermark import WatermarkConfig

THIRTY_MIN = 1800
THREE_HOURS = 10800
# Late events at lateness 30 min: srv-09 network events whose event time is more than 30 min
# behind that host's newest event when the stalled batch is delivered.
EXPECTED_LATE_AT_30M = 159


@pytest.fixture(scope="module")
def dataset():
    return generate()


@pytest.fixture(scope="module")
def rules():
    return default_rules()


@pytest.fixture(scope="module")
def run30(dataset, rules):
    return run_stream(rules, WatermarkConfig(THIRTY_MIN, THIRTY_MIN), dataset.events)


@pytest.fixture(scope="module")
def run3h(dataset, rules):
    return run_stream(rules, WatermarkConfig(THREE_HOURS, THREE_HOURS), dataset.events)


def alerted(injections, alerts):
    seen = {a.event_ids for a in alerts}
    return {i.label for i in injections if i.event_ids in seen}


def test_dataset_shape(dataset):
    hosts = {e.host for e in dataset.events}
    assert len(hosts) == 50
    assert 59_000 <= len(dataset.events) <= 61_000
    assert len(dataset.chains) == 9 and len(dataset.decoys) == 3
    assert len({i.host for i in dataset.chains}) == 7
    assert len({e.event_id for e in dataset.events}) == len(dataset.events)
    assert all(e.arrival_time >= e.event_time for e in dataset.events)
    keys = [(e.arrival_time, e.event_time, e.event_id) for e in dataset.events]
    assert keys == sorted(keys)


def test_generator_is_deterministic():
    def digest(seed):
        lines = "".join(e.to_json() + "\n" for e in generate(seed, 3000).events)
        return hashlib.sha256(lines.encode()).hexdigest()

    assert digest(23) == digest(23)
    assert digest(23) != digest(24)


def test_arrival_delays_by_event_type_on_ordinary_hosts(dataset):
    special = {*OFFLINE_HOSTS, "srv-09"}
    worst = defaultdict(int)
    for e in dataset.events:
        if e.host not in special:
            category = e.fields["event.category"]
            worst[category] = max(worst[category], e.arrival_time - e.event_time)
    assert worst["process"] <= 5 and worst["registry"] <= 5
    assert 200 < worst["file"] <= 300
    assert 600 < worst["network"] <= 900


def test_offline_laptops_deliver_their_whole_window_at_once(dataset):
    for host, start in OFFLINE_HOSTS.items():
        lo, hi = BASE_TIME + start, BASE_TIME + start + 7200
        inside = [e for e in dataset.events if e.host == host and lo <= e.event_time < hi]
        assert len(inside) > 200
        assert {e.arrival_time for e in inside} == {hi}


def test_streaming_alerts_equal_oracle_on_events_not_reported_late(dataset, rules, run30):
    late_ids = {x.event_id for x in run30.late_events}
    assert late_ids, "the 30 minute run is expected to report late events"
    kept = [e for e in dataset.events if e.event_id not in late_ids]
    assert run30.alerts == evaluate(rules, kept).alerts


def test_lateness_30m_alerts_on_8_of_9_chains_including_both_offline_laptops(dataset, run30):
    found = alerted(dataset.chains, run30.alerts)
    assert found == {"c1", "c2", "c3", "c4", "c5", "c6", "c7", "c8"}
    assert len(run30.alerts) == 8
    laptops = {i.label for i in dataset.chains if i.host in OFFLINE_HOSTS}
    assert laptops == {"c7", "c8"} and laptops <= found


def test_lateness_30m_srv09_chain_is_missed_and_its_network_events_are_late(dataset, run30):
    chain = next(i for i in dataset.chains if i.host == "srv-09")
    assert chain.label not in alerted(dataset.chains, run30.alerts)
    late = run30.late_events
    assert len(late) == EXPECTED_LATE_AT_30M
    assert {x.host for x in late} == {"srv-09"}
    by_id = {e.event_id: e for e in dataset.events}
    assert {by_id[x.event_id].fields["event.category"] for x in late} == {"network"}
    assert chain.event_ids[-1] in {x.event_id for x in late}
    assert all(x.late_by > 0 and x.arrival_time > x.event_time + THIRTY_MIN for x in late)


def test_lateness_3h_alerts_on_all_9_chains_and_nothing_is_late(dataset, rules, run3h):
    assert run3h.late_events == []
    assert alerted(dataset.chains, run3h.alerts) == {f"c{n}" for n in range(1, 10)}
    assert len(run3h.alerts) == 9
    assert run3h.alerts == evaluate(rules, dataset.events).alerts


def test_oracle_finds_exactly_the_nine_chains(dataset, rules):
    result = evaluate(rules, dataset.events)
    assert {a.event_ids for a in result.alerts} == {i.event_ids for i in dataset.chains}


def test_no_decoy_alerts_at_either_lateness(dataset, run30, run3h):
    decoy_events = {i for d in dataset.decoys for i in d.event_ids}
    for run in (run30, run3h):
        alerted_events = {i for a in run.alerts for i in a.event_ids}
        assert not decoy_events & alerted_events
    assert {d.label for d in dataset.decoys} == {"d1", "d2", "d3"}


def test_decoys_exercise_until_maxspan_and_join(dataset):
    rules_by_label = {d.label: d.rule_id for d in dataset.decoys}
    assert rules_by_label == {
        "d1": "office-script-egress",
        "d2": "temp-service-install-start",
        "d3": "office-script-egress",
    }


def test_state_is_empty_after_flush(run30, run3h):
    for run in (run30, run3h):
        assert run.buffered_events == 0
        assert run.partial_matches == 0


def window_bound(rule, host_events):
    """Documented bound on one rule's partial matches on one host: for every stage, the most
    events matching that step inside any maxspan window (a partial match at stage k holds a
    step-k event no older than maxspan)."""
    total = 0
    for step in rule.steps[:-1]:
        times = [e.event_time for e in host_events if step.where.matches(e.fields)]
        low, peak = 0, 0
        for high, time in enumerate(times):
            while time - times[low] > rule.maxspan:
                low += 1
            peak = max(peak, high - low + 1)
        total += peak
    return total


def buffer_bound(host_events, lateness):
    """Documented bound on one host's reorder buffer: after each release a buffered event has an
    event time no more than the lateness behind the host's newest event, so it holds at most the
    events inside one closed window of that width, plus the one event being admitted before the
    release that follows it."""
    times = sorted(e.event_time for e in host_events)
    low, peak = 0, 0
    for high, time in enumerate(times):
        while time - times[low] > lateness:
            low += 1
        peak = max(peak, high - low + 1)
    return peak + 1


def per_host(dataset):
    grouped = defaultdict(list)
    for event in dataset.events:
        grouped[event.host].append(event)
    return grouped


def test_partial_match_count_never_exceeds_the_documented_bound(dataset, rules, run30, run3h):
    hosts = per_host(dataset)
    ordered = {h: sorted(es, key=lambda e: e.order_key) for h, es in hosts.items()}
    for rule in rules:
        for host, host_events in ordered.items():
            machine = RuleMachine(rule)
            peak = 0
            for event in host_events:
                machine.process(event)
                peak = max(peak, machine.size)
            assert peak <= window_bound(rule, host_events), (rule.id, host)
            machine.close()
            assert machine.size == 0
    for run in (run30, run3h):
        peaks = run.peak_partials_by_rule_host
        assert peaks and max(peaks.values()) > 0
        for (rule_id, host), peak in peaks.items():
            rule = next(r for r in rules if r.id == rule_id)
            assert peak <= window_bound(rule, ordered[host]), (rule_id, host)
        assert 0 < run.stats().max_partial_matches


def test_buffer_peak_is_bounded_by_the_lateness_window(dataset, run30, run3h):
    hosts = per_host(dataset)
    for run, lateness in ((run30, THIRTY_MIN), (run3h, THREE_HOURS)):
        peaks = run.peak_buffer_by_host
        assert peaks
        for host, peak in peaks.items():
            assert peak <= buffer_bound(hosts[host], lateness), (lateness, host)
        assert run.stats().max_buffered_events <= sum(peaks.values())
    assert run30.stats().max_buffered_events < run3h.stats().max_buffered_events


def test_alert_ids_and_ordering_are_deterministic_across_runs(dataset, rules, run30):
    again = run_stream(rules, WatermarkConfig(THIRTY_MIN, THIRTY_MIN), dataset.events)
    assert [a.alert_id for a in again.alerts] == [a.alert_id for a in run30.alerts]
    keys = [a.sort_key for a in run30.alerts]
    assert keys == sorted(keys)
    assert [a.completion_time for a in run30.alerts] == sorted(
        a.completion_time for a in run30.alerts
    )


def test_watermark_lag_percentiles_reflect_the_lateness_bound(run30, run3h):
    s30, s3h = run30.stats(), run3h.stats()
    assert THIRTY_MIN <= s30.watermark_lag_p50 < THIRTY_MIN + 300
    assert s30.watermark_lag_p99 >= s30.watermark_lag_p50
    assert THREE_HOURS <= s3h.watermark_lag_p50 < THREE_HOURS + 300
    assert s30.events == s3h.events == 60_029
