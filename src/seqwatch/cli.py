"""Command line interface: gen, run, batch, stats."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer

from seqwatch import __version__
from seqwatch.batch import evaluate
from seqwatch.duration import format_duration, parse_duration
from seqwatch.engine import Engine, LateEvent
from seqwatch.events import Event, read_events, write_events
from seqwatch.gen import DEFAULT_EVENTS, DEFAULT_SEED, generate
from seqwatch.nfa import Alert
from seqwatch.report import alerts_table, late_summary, stats_block
from seqwatch.rules import Rule, RuleError, default_rules, load_rules
from seqwatch.watermark import ConfigError, WatermarkConfig

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    pretty_exceptions_enable=False,
    rich_markup_mode=None,
    help="Event-time sequence detection over out-of-order EDR telemetry.",
)

EventsArg = Annotated[
    Path, typer.Argument(exists=True, dir_okay=False, readable=True, help="JSON Lines events.")
]
RulesOpt = Annotated[
    Path | None, typer.Option("--rules", help="Rule file (default: the packaged EDR pack).")
]
LatenessOpt = Annotated[str, typer.Option("--lateness", help="Allowed lateness, e.g. 30m or 3h.")]
IdleOpt = Annotated[
    str | None, typer.Option("--idle-timeout", help="Idle flush timeout (default: the lateness).")
]


def _duration(value: str, option: str) -> int:
    try:
        return parse_duration(value)
    except ValueError as error:
        raise typer.BadParameter(str(error), param_hint=option) from error


def _rules(path: Path | None) -> list[Rule]:
    try:
        return load_rules(path) if path else default_rules()
    except RuleError as error:
        raise typer.BadParameter(str(error), param_hint="--rules") from error


def _config(lateness: str, idle: str | None) -> WatermarkConfig:
    seconds = _duration(lateness, "--lateness")
    idle_seconds = _duration(idle, "--idle-timeout") if idle is not None else seconds
    try:
        return WatermarkConfig(seconds, idle_seconds)
    except ConfigError as error:
        raise typer.BadParameter(str(error), param_hint="--idle-timeout") from error


def _read(path: Path) -> list[Event]:
    try:
        return list(read_events(path))
    except ValueError as error:
        raise typer.BadParameter(str(error)) from error


def _stream(rules: list[Rule], config: WatermarkConfig, events: list[Event]) -> Engine:
    engine = Engine(rules, config)
    try:
        for event in events:
            engine.ingest(event)
    except ValueError as error:
        raise typer.BadParameter(str(error)) from error
    engine.flush()
    return engine


@app.command()
def gen(
    out: Annotated[Path, typer.Option("--out", help="Events file (JSON Lines).")] = Path(
        "events.jsonl"
    ),
    truth: Annotated[
        Path | None, typer.Option("--truth", help="Also write the planted chains.")
    ] = None,
    seed: Annotated[int, typer.Option("--seed", help="Random seed.")] = DEFAULT_SEED,
    events: Annotated[
        int, typer.Option("--events", min=0, help="Benign event count.")
    ] = DEFAULT_EVENTS,
) -> None:
    """Write seeded synthetic EDR telemetry, in arrival order."""
    dataset = generate(seed, events)
    count = write_events(out, dataset.events)
    typer.echo(f"wrote {count} events to {out}")
    if truth is not None:
        truth.write_text(json.dumps(dataset.truth(), indent=2) + "\n", encoding="utf-8")
        typer.echo(f"wrote {len(dataset.injections)} planted chains and decoys to {truth}")


@app.command()
def run(
    events_file: EventsArg,
    rules: RulesOpt = None,
    lateness: LatenessOpt = "30m",
    idle_timeout: IdleOpt = None,
    late_out: Annotated[
        Path | None, typer.Option("--late-out", help="Write late events here.")
    ] = None,
) -> None:
    """Stream events in file (arrival) order and print alerts and late events."""
    config = _config(lateness, idle_timeout)
    rule_list = _rules(rules)
    engine = _stream(rule_list, config, _read(events_file))
    stats = engine.stats()
    typer.echo(
        f"seqwatch run: lateness {format_duration(config.lateness)}, "
        f"idle timeout {format_duration(config.idle_timeout)}, "
        f"{stats.events} events, {len(rule_list)} rules"
    )
    typer.echo(f"alerts: {stats.alerts}")
    typer.echo(alerts_table(engine.alerts))
    typer.echo("")
    typer.echo(late_summary(engine.late_events))
    if late_out is not None:
        _write_late(late_out, engine.late_events)


def _write_late(path: Path, late: list[LateEvent]) -> None:
    lines = [
        json.dumps(
            {
                "host": e.host,
                "event_id": e.event_id,
                "event_time": e.event_time,
                "arrival_time": e.arrival_time,
                "late_by": e.late_by,
                "reason": e.reason,
            }
        )
        for e in late
    ]
    path.write_text("".join(line + "\n" for line in lines), encoding="utf-8")


@app.command()
def batch(events_file: EventsArg, rules: RulesOpt = None) -> None:
    """Reference evaluator: sort all events by event time, then detect."""
    result = evaluate(_rules(rules), _read(events_file))
    alerts: list[Alert] = result.alerts
    typer.echo(
        f"seqwatch batch: oracle over all events sorted by event time, alerts: {len(alerts)}"
    )
    typer.echo(alerts_table(alerts))


@app.command()
def stats(
    events_file: EventsArg,
    rules: RulesOpt = None,
    lateness: LatenessOpt = "30m",
    idle_timeout: IdleOpt = None,
) -> None:
    """Print state-size, lateness and watermark-lag statistics for a stream."""
    config = _config(lateness, idle_timeout)
    engine = _stream(_rules(rules), config, _read(events_file))
    typer.echo(stats_block(engine.stats()))


@app.callback()
def main() -> None:
    """seqwatch command group."""


@app.command()
def version() -> None:
    """Print the version."""
    typer.echo(__version__)
