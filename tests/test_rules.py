import pytest

from helpers import PARENT_CHILD
from seqwatch.duration import format_duration, parse_duration
from seqwatch.rules import RuleError, default_rules, parse_predicate, parse_rules


def match(spec, fields):
    return parse_predicate(spec, "test").matches(fields)


def test_eq_is_case_insensitive_for_strings_and_exact_for_numbers():
    assert match({"name": "WinWord.EXE"}, {"name": "winword.exe"})
    assert match({"pid": 4}, {"pid": 4})
    assert not match({"pid": 4}, {"pid": 5})


def test_in_operator():
    spec = {"name": {"in": ["a.exe", "B.exe"]}}
    assert match(spec, {"name": "b.EXE"})
    assert not match(spec, {"name": "c.exe"})


def test_startswith_endswith_contains():
    assert match({"p": {"startswith": "C:\\Users"}}, {"p": "c:\\users\\x"})
    assert match({"p": {"endswith": ".ZIP"}}, {"p": "a.zip"})
    assert match({"p": {"contains": "\\Temp\\"}}, {"p": "c:\\windows\\temp\\x.exe"})
    assert not match({"p": {"contains": "temp"}}, {"p": "c:\\windows\\x.exe"})


def test_regex_is_case_insensitive_search():
    spec = {"f": {"regex": r"\.(zip|7z)$"}}
    assert match(spec, {"f": "Backup.7Z"})
    assert not match(spec, {"f": "backup.7z.txt"})


def test_multiple_conditions_are_anded_and_missing_field_never_matches():
    spec = {"a": "x", "b": {"startswith": "y"}}
    assert match(spec, {"a": "X", "b": "yes"})
    assert not match(spec, {"a": "x"})
    assert not match(spec, {"a": "x", "b": "no"})


def test_string_operators_do_not_match_numbers():
    assert not match({"pid": {"contains": "1"}}, {"pid": 1})


def test_packaged_pack_has_six_valid_rules_partitioned_by_host():
    rules = default_rules()
    assert [r.id for r in rules] == [
        "office-script-egress",
        "debug-privilege-lsass",
        "temp-service-install-start",
        "archive-large-upload",
        "scheduled-task-create-run",
        "browser-credentials-egress",
    ]
    assert all("host.id" in r.by for r in rules)
    assert rules[0].maxspan == 600
    assert rules[0].until is not None
    assert rules[0].steps[1].join.step_index == 0


@pytest.mark.parametrize(
    ("text", "needles"),
    [
        (
            PARENT_CHILD.replace("{kind: parent}", "{kind: {gt: 3}}"),
            ["rule 'spawn'", "step 'parent'", "unknown operator 'gt'"],
        ),
        (
            PARENT_CHILD.replace("step: parent", "step: ghost"),
            ["rule 'spawn'", "step 'child'", "unknown step 'ghost'"],
        ),
        (
            PARENT_CHILD.replace("    maxspan: 60s\n", ""),
            ["rule 'spawn'", "missing 'maxspan'"],
        ),
        (
            PARENT_CHILD.replace("by: [host.id]", "by: [user]"),
            ["rule 'spawn'", "host.id"],
        ),
        (
            PARENT_CHILD.replace("maxspan: 60s", "maxspan: soon"),
            ["rule 'spawn'", "maxspan"],
        ),
        (
            PARENT_CHILD.replace("id: child", "id: parent"),
            ["rule 'spawn'", "step 'parent'", "duplicate step id"],
        ),
        (
            PARENT_CHILD.replace("{kind: parent}", "{kind: {regex: '('}}"),
            ["rule 'spawn'", "step 'parent'", "invalid regex"],
        ),
        (
            PARENT_CHILD.replace("{kind: parent}", "{}"),
            ["rule 'spawn'", "step 'parent'", "non-empty mapping"],
        ),
        (
            PARENT_CHILD.replace(
                "        where: {kind: parent}\n",
                "        where: {kind: parent}\n"
                "        join: {field: a, step: parent, step_field: b}\n",
            ),
            ["rule 'spawn'", "step 'parent'", "first step cannot have a join"],
        ),
        (
            PARENT_CHILD.replace("step: parent", "step: child"),
            ["rule 'spawn'", "step 'child'", "earlier step"],
        ),
        (
            PARENT_CHILD.replace("step_field: pid}", "step_fields: pid}"),
            ["rule 'spawn'", "step 'child'", "unknown keys"],
        ),
        (
            "rules:\n  - id: lonely\n    by: [host.id]\n    maxspan: 1m\n"
            "    steps:\n      - {id: only, where: {a: 1}}\n",
            ["rule 'lonely'", "at least two steps"],
        ),
        (
            PARENT_CHILD + PARENT_CHILD.split("rules:\n", 1)[1],
            ["rule 'spawn'", "duplicate rule id"],
        ),
    ],
)
def test_invalid_rules_are_rejected_with_rule_and_step_named(text, needles):
    with pytest.raises(RuleError) as error:
        parse_rules(text)
    for needle in needles:
        assert needle in str(error.value)


def test_unparseable_yaml_and_empty_files_are_rejected():
    with pytest.raises(RuleError, match="not valid YAML"):
        parse_rules("rules: [unclosed")
    with pytest.raises(RuleError, match="non-empty 'rules' list"):
        parse_rules("rules: []")


def test_durations_parse_and_format():
    assert parse_duration("90s") == 90
    assert parse_duration("30m") == 1800
    assert parse_duration("3h") == 10800
    assert parse_duration("1d") == 86400
    assert parse_duration(45) == 45
    assert format_duration(1800) == "30m"
    assert format_duration(7200) == "2h"
    assert format_duration(5359) == "5359s"
    assert format_duration(0) == "0s"
    for bad in ("soon", "-5m", "1.5h", True, ""):
        with pytest.raises(ValueError, match="duration"):
            parse_duration(bad)
