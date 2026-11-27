import json
import re

import pytest
from typer.testing import CliRunner

from seqwatch.cli import app
from seqwatch.events import Event, read_events, write_events

runner = CliRunner()


def clean(text: str) -> str:
    text = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", text)
    return re.sub(r"\s+", " ", text).strip()


@pytest.fixture(scope="module")
def small(tmp_path_factory):
    folder = tmp_path_factory.mktemp("cli")
    events, truth = folder / "events.jsonl", folder / "truth.json"
    result = runner.invoke(
        app,
        ["gen", "--seed", "23", "--events", "3000", "--out", str(events), "--truth", str(truth)],
    )
    assert result.exit_code == 0, result.output
    return events, truth


def test_gen_writes_events_in_arrival_order_and_the_planted_truth(small):
    events, truth = small
    rows = list(read_events(events))
    assert len(rows) == 3029
    arrivals = [e.arrival_time for e in rows]
    assert arrivals == sorted(arrivals)
    planted = json.loads(truth.read_text())
    assert [i["label"] for i in planted["injections"]][:3] == ["c1", "c2", "c3"]
    assert planted["stall"]["host"] == "srv-09"
    assert sorted(planted["offline"]) == ["lt-01", "lt-02"]


def test_run_with_3h_lateness_prints_nine_alerts_and_no_late_events(small):
    result = runner.invoke(app, ["run", str(small[0]), "--lateness", "3h"])
    assert result.exit_code == 0, result.output
    out = clean(result.output)
    assert "lateness 3h, idle timeout 3h, 3029 events, 6 rules" in out
    assert "alerts: 9" in out
    assert "late events: 0" in out
    for rule in ("office-script-egress", "archive-large-upload", "browser-credentials-egress"):
        assert rule in out


def test_run_with_30m_lateness_reports_the_stalled_host_and_writes_late_file(small, tmp_path):
    late_file = tmp_path / "late.jsonl"
    result = runner.invoke(
        app, ["run", str(small[0]), "--lateness", "30m", "--late-out", str(late_file)]
    )
    assert result.exit_code == 0, result.output
    out = clean(result.output)
    assert "alerts: 8" in out
    assert re.search(r"late events: \d+ on 1 host HOST LATE MAX LATE BY REASON srv-09 \d+", out)
    rows = [json.loads(line) for line in late_file.read_text().splitlines()]
    assert rows and {r["host"] for r in rows} == {"srv-09"}
    assert all(r["late_by"] > 0 and r["reason"] == "behind_watermark" for r in rows)


def test_batch_runs_the_oracle_over_all_events(small):
    result = runner.invoke(app, ["batch", str(small[0])])
    assert result.exit_code == 0, result.output
    assert "oracle over all events sorted by event time, alerts: 9" in clean(result.output)


def test_stats_block_lists_every_counter(small):
    result = runner.invoke(app, ["stats", str(small[0]), "--lateness", "3h"])
    out = clean(result.output)
    assert result.exit_code == 0, result.output
    assert "events processed 3029 alerts 9 late events 0" in out
    for label in ("max buffered events", "max partial matches", "watermark lag p50", "p99"):
        assert label in out


def test_idle_timeout_shorter_than_lateness_is_rejected(small):
    result = runner.invoke(
        app, ["run", str(small[0]), "--lateness", "30m", "--idle-timeout", "10m"]
    )
    assert result.exit_code == 2
    assert "must be at least the lateness" in clean(result.output)


def test_invalid_rule_file_is_rejected_naming_rule_and_step(small, tmp_path):
    bad = tmp_path / "bad.yml"
    bad.write_text(
        "rules:\n  - id: broken\n    by: [host.id]\n    maxspan: 5m\n    steps:\n"
        "      - {id: one, where: {a: 1}}\n"
        "      - {id: two, where: {b: {gt: 1}}}\n",
        encoding="utf-8",
    )
    result = runner.invoke(app, ["run", str(small[0]), "--rules", str(bad)])
    assert result.exit_code == 2
    out = clean(result.output)
    assert "rule 'broken'" in out and "step 'two'" in out and "unknown operator 'gt'" in out


def test_events_out_of_arrival_order_are_rejected(tmp_path):
    path = tmp_path / "unsorted.jsonl"
    write_events(
        path,
        [
            Event(1, 10, 50, {"host.id": "h"}),
            Event(2, 11, 40, {"host.id": "h"}),
        ],
    )
    result = runner.invoke(app, ["run", str(path)])
    assert result.exit_code == 2
    assert "ingest events in arrival order" in clean(result.output)


def test_event_json_round_trip_and_bad_lines(tmp_path):
    event = Event(7, 100, 130, {"host.id": "h1", "process.name": "a.exe", "process.pid": 4})
    assert Event.from_json(event.to_json()) == event
    path = tmp_path / "bad.jsonl"
    path.write_text('{"event_id": 1}\n', encoding="utf-8")
    result = runner.invoke(app, ["run", str(path)])
    assert result.exit_code == 2
    assert "lacks event_time, arrival_time" in clean(result.output)
    with pytest.raises(ValueError, match="no host.id"):
        Event(1, 1, 1, {})


def test_version_command():
    result = runner.invoke(app, ["version"])
    assert result.output.strip() == "0.1.0"


def test_event_arriving_before_it_happened_is_rejected():
    with pytest.raises(ValueError, match="arrives .* before it happened"):
        Event(1, 100, 99, {"host.id": "h"})
