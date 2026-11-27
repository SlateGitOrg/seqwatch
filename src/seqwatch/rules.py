"""YAML sequence rules: parsing, validation and predicate compilation.

A rule file is a mapping with a ``rules`` list (a bare list also works)::

    rules:
      - id: office-script-egress
        by: [host.id]            # must include host.id
        maxspan: 10m
        until: {event.action: exit, process.name: {in: [wscript.exe]}}   # optional
        steps:
          - id: office
            where: {process.name: {in: [winword.exe]}}
          - id: scripthost
            where: {process.name: wscript.exe}
            join: {field: process.parent_pid, step: office, step_field: process.pid}

Every validation error names the rule and, where it applies, the step.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from seqwatch.duration import parse_duration
from seqwatch.events import HOST_FIELD

OPERATORS = ("eq", "in", "startswith", "endswith", "contains", "regex")
NO_JOIN: tuple[()] = ()


class RuleError(ValueError):
    """A rule file or rule is invalid."""


def normalise(value: Any) -> Any:
    """Case-fold strings so that comparisons and join values ignore case."""
    return value.casefold() if isinstance(value, str) else value


@dataclass(frozen=True)
class Clause:
    field: str
    op: str
    value: Any
    test: Callable[[Any], bool]


@dataclass(frozen=True)
class Predicate:
    """A conjunction of per-field clauses. A missing field never matches."""

    clauses: tuple[Clause, ...]

    def matches(self, fields: Mapping[str, Any]) -> bool:
        for clause in self.clauses:
            value = fields.get(clause.field)
            if value is None or not clause.test(normalise(value)):
                return False
        return True


@dataclass(frozen=True)
class Join:
    """Ties ``field`` of this step to ``step_field`` of the earlier step at ``step_index``."""

    field: str
    step_index: int
    step_field: str


@dataclass(frozen=True)
class Step:
    id: str
    where: Predicate
    join: Join | None = None


@dataclass(frozen=True)
class Rule:
    id: str
    by: tuple[str, ...]
    maxspan: int
    steps: tuple[Step, ...]
    until: Predicate | None = None
    description: str = ""


def _scalar(value: Any) -> bool:
    return isinstance(value, str | int | float) and not isinstance(value, bool)


def _make_test(op: str, value: Any, where: str) -> Callable[[Any], bool]:
    if op == "eq":
        if not _scalar(value):
            raise RuleError(f"{where}: 'eq' needs a string or number, got {value!r}")
        wanted = normalise(value)
        return lambda actual: actual == wanted
    if op == "in":
        if not isinstance(value, list) or not value or not all(_scalar(v) for v in value):
            raise RuleError(f"{where}: 'in' needs a non-empty list of strings or numbers")
        allowed = {normalise(v) for v in value}
        return lambda actual: actual in allowed
    if not isinstance(value, str) or value == "":
        raise RuleError(f"{where}: '{op}' needs a non-empty string, got {value!r}")
    if op == "regex":
        try:
            pattern = re.compile(value, re.IGNORECASE)
        except re.error as error:
            raise RuleError(f"{where}: invalid regex {value!r}: {error}") from error
        return lambda actual: isinstance(actual, str) and pattern.search(actual) is not None
    needle = value.casefold()
    if op == "startswith":
        return lambda actual: isinstance(actual, str) and actual.startswith(needle)
    if op == "endswith":
        return lambda actual: isinstance(actual, str) and actual.endswith(needle)
    return lambda actual: isinstance(actual, str) and needle in actual


def parse_predicate(spec: Any, where: str) -> Predicate:
    """Compile ``{field: scalar}`` or ``{field: {op: value, ...}}`` into a Predicate."""
    if not isinstance(spec, dict) or not spec:
        raise RuleError(f"{where}: predicate must be a non-empty mapping of field to condition")
    clauses: list[Clause] = []
    for field, condition in spec.items():
        if not isinstance(field, str):
            raise RuleError(f"{where}: field names must be strings, got {field!r}")
        if isinstance(condition, dict):
            if not condition:
                raise RuleError(f"{where}: field '{field}' has an empty condition")
            ops = list(condition.items())
        else:
            ops = [("eq", condition)]
        for op, value in ops:
            if op not in OPERATORS:
                raise RuleError(
                    f"{where}: unknown operator '{op}' on field '{field}' "
                    f"(allowed: {', '.join(OPERATORS)})"
                )
            clauses.append(Clause(field, op, value, _make_test(op, value, where)))
    return Predicate(tuple(clauses))


def _parse_join(spec: Any, index: int, ids: list[str], where: str) -> Join:
    if index == 0:
        raise RuleError(f"{where}: the first step cannot have a join")
    if not isinstance(spec, dict):
        raise RuleError(f"{where}: join must be a mapping with field, step and step_field")
    unknown = sorted(set(spec) - {"field", "step", "step_field"})
    if unknown:
        raise RuleError(f"{where}: join has unknown keys: {', '.join(map(str, unknown))}")
    for key in ("field", "step", "step_field"):
        if not isinstance(spec.get(key), str) or not spec[key]:
            raise RuleError(f"{where}: join is missing '{key}'")
    target = spec["step"]
    if target not in ids:
        raise RuleError(f"{where}: join references unknown step '{target}'")
    target_index = ids.index(target)
    if target_index >= index:
        raise RuleError(f"{where}: join must reference an earlier step, not '{target}'")
    return Join(spec["field"], target_index, spec["step_field"])


def _parse_rule(spec: Any, position: int) -> Rule:
    label = f"rule #{position}"
    if not isinstance(spec, dict):
        raise RuleError(f"{label}: must be a mapping")
    rule_id = spec.get("id")
    if not isinstance(rule_id, str) or not rule_id:
        raise RuleError(f"{label}: missing 'id'")
    label = f"rule '{rule_id}'"
    unknown = sorted(set(spec) - {"id", "description", "by", "maxspan", "until", "steps"})
    if unknown:
        raise RuleError(f"{label}: unknown keys: {', '.join(map(str, unknown))}")
    by = spec.get("by")
    if not isinstance(by, list) or not by or not all(isinstance(f, str) for f in by):
        raise RuleError(f"{label}: 'by' must be a non-empty list of field names")
    if HOST_FIELD not in by:
        raise RuleError(
            f"{label}: 'by' must include {HOST_FIELD} (rules are partitioned by host; "
            "watermarks are per host)"
        )
    if len(set(by)) != len(by):
        raise RuleError(f"{label}: 'by' lists a field twice")
    if "maxspan" not in spec:
        raise RuleError(f"{label}: missing 'maxspan'")
    try:
        maxspan = parse_duration(spec["maxspan"])
    except ValueError as error:
        raise RuleError(f"{label}: maxspan: {error}") from error
    if maxspan <= 0:
        raise RuleError(f"{label}: maxspan must be positive")
    raw_steps = spec.get("steps")
    if not isinstance(raw_steps, list) or len(raw_steps) < 2:
        raise RuleError(f"{label}: 'steps' must list at least two steps")
    ids: list[str] = []
    for number, raw in enumerate(raw_steps, start=1):
        step_id = raw.get("id", f"step{number}") if isinstance(raw, dict) else None
        if not isinstance(step_id, str) or not step_id:
            raise RuleError(f"{label}, step #{number}: must be a mapping with a string id")
        if step_id in ids:
            raise RuleError(f"{label}, step '{step_id}': duplicate step id")
        ids.append(step_id)
    steps: list[Step] = []
    for index, raw in enumerate(raw_steps):
        where = f"{label}, step '{ids[index]}'"
        unknown = sorted(set(raw) - {"id", "where", "join"})
        if unknown:
            raise RuleError(f"{where}: unknown keys: {', '.join(map(str, unknown))}")
        if "where" not in raw:
            raise RuleError(f"{where}: missing 'where'")
        predicate = parse_predicate(raw["where"], where)
        join = _parse_join(raw["join"], index, ids, where) if "join" in raw else None
        steps.append(Step(ids[index], predicate, join))
    until = parse_predicate(spec["until"], f"{label}, until") if "until" in spec else None
    description = spec.get("description", "")
    return Rule(rule_id, tuple(by), maxspan, tuple(steps), until, str(description))


def parse_rules(text: str) -> list[Rule]:
    """Parse and validate rules from YAML text."""
    try:
        document = yaml.safe_load(text)
    except yaml.YAMLError as error:
        raise RuleError(f"rules are not valid YAML: {error}") from error
    if isinstance(document, dict):
        document = document.get("rules")
    if not isinstance(document, list) or not document:
        raise RuleError("expected a non-empty 'rules' list")
    rules = [_parse_rule(spec, position) for position, spec in enumerate(document, start=1)]
    seen: set[str] = set()
    for rule in rules:
        if rule.id in seen:
            raise RuleError(f"rule '{rule.id}': duplicate rule id")
        seen.add(rule.id)
    return rules


def load_rules(path: Path) -> list[Rule]:
    return parse_rules(path.read_text(encoding="utf-8"))


def default_rules() -> list[Rule]:
    """The packaged six-rule EDR pack."""
    text = resources.files("seqwatch").joinpath("data/edr-pack.yml").read_text(encoding="utf-8")
    return parse_rules(text)
