"""YAML reads the same on every PyYAML release, and a value nobody can use names its file."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from evidence_collector.parsers._common import ParseError, load_yaml_or_json, safe_load_yaml

_MAPPINGS = """
base: &base {level: high, owner: appsec}
child: &child {<<: *base, level: low}
plain: &plain {<<: *base}
other: &other {level: none, contact: ops}
"""
_HIGH = {"level": "high", "owner": "appsec"}
_LOW = {"level": "low", "owner": "appsec"}
_MIXED = {"level": "none", "owner": "appsec", "contact": "ops"}


@pytest.mark.parametrize(
    ("merge", "expected"),
    [
        pytest.param("<<: *child", _LOW, id="one mapping"),
        pytest.param("<<: [*base, *child]", _HIGH, id="a mapping, then one made from it"),
        pytest.param("<<: [*child, *base]", _LOW, id="one made from it, then the mapping"),
        pytest.param("<<: [*plain, *child]", _HIGH, id="two made from the same one"),
        pytest.param("<<: [*child, *plain]", _LOW, id="the same two, the other way round"),
        pytest.param("<<: [*other, *child]", _MIXED, id="two unrelated"),
        pytest.param("<<: [*base, *child], level: own", _HIGH | {"level": "own"}, id="own key"),
        pytest.param("level: own, <<: [*base, *child]", _HIGH | {"level": "own"}, id="own first"),
        pytest.param("<<: *base, <<: *other", _MIXED, id="two merge keys"),
    ],
)
def test_a_merge_follows_the_yaml_rule(merge: str, expected: dict[str, str]) -> None:
    """The own keys win, then the first mapping of the list."""
    assert safe_load_yaml(f"{_MAPPINGS}read: {{{merge}}}\n")["read"] == expected


@pytest.mark.parametrize("merged", ["1", "[*base, 1]", "[[*base]]"])
def test_a_merge_of_something_else_is_refused(merged: str) -> None:
    with pytest.raises(yaml.YAMLError, match="expected a mapping"):
        safe_load_yaml(f"{_MAPPINGS}read: {{<<: {merged}}}\n")


def test_merges_that_multiply_are_refused(tmp_path: Path) -> None:
    """Each level merges the one before it ten times: 10**8 pairs from under 1 KB."""
    lines = ["l0: &l0 {a: 1, b: 2, c: 3}"]
    for level in range(1, 9):
        lines.append(f"l{level}: &l{level} {{<<: [{', '.join([f'*l{level - 1}'] * 10)}]}}")
    path = tmp_path / "bomb.yaml"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    with pytest.raises(ParseError, match="alias"):
        load_yaml_or_json(path)


def _places(count: int) -> str:
    return ":".join(["1"] * count)


def test_a_base_60_integer_is_read_up_to_its_limit() -> None:
    assert safe_load_yaml("time: 12:30:45") == {"time": 45045}
    assert safe_load_yaml(f"long: {_places(1000)}")["long"] > 60**999


@pytest.mark.parametrize(
    "value",
    [
        pytest.param(_places(1001), id="plain"),
        pytest.param(f"!!int {{=: '{_places(1001)}'}}", id="under the value key"),
    ],
)
def test_a_longer_base_60_integer_is_refused(tmp_path: Path, value: str) -> None:
    """CVE-2026-142207: PyYAML before 6.0.5 reads it in time that grows with its square."""
    path = tmp_path / "number.yaml"
    path.write_text(f"long: {value}\n", encoding="utf-8")
    with pytest.raises(ParseError, match=r"(?s)number\.yaml.*more than 1000 places"):
        load_yaml_or_json(path)


def test_a_base_60_fraction_too_large_for_a_float_names_its_file(tmp_path: Path) -> None:
    path = tmp_path / "fraction.yaml"
    path.write_text(f"long: {_places(500)}.5\n", encoding="utf-8")
    with pytest.raises(ParseError, match=r"Invalid YAML value in .*fraction\.yaml"):
        load_yaml_or_json(path)


@pytest.mark.parametrize(
    "value",
    [
        pytest.param("0x" + "f" * 4000, id="hexadecimal"),
        pytest.param("-0x" + "f" * 4000, id="negative"),
        pytest.param("0b" + "1" * 20000, id="binary"),
        pytest.param("0" + "7" * 5000, id="octal"),
        pytest.param("[1, {deep: 0x" + "f" * 4000 + "}]", id="nested"),
        pytest.param("{? 0x" + "f" * 4000 + " : as a key}", id="key"),
    ],
)
def test_an_integer_python_cannot_write_names_its_file(tmp_path: Path, value: str) -> None:
    """Python reads these in any length and refuses to write more than 4300 digits."""
    path = tmp_path / "integer.yaml"
    path.write_text(f"value: {value}\n", encoding="utf-8")

    with pytest.raises(ParseError, match=r"Invalid YAML value in .*integer\.yaml.*4300 digits"):
        load_yaml_or_json(path)
