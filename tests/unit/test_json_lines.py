"""The shared JSON Lines reader keeps count of what it could not read."""

from __future__ import annotations

from evidence_collector.parsers._common import split_json_lines


def test_every_line_read_gives_no_reason() -> None:
    lines = split_json_lines(['{"a": 1}\n', "\n", "   \n", '{"b": 2}'])
    assert lines.records == [{"a": 1}, {"b": 2}]
    assert lines.unreadable == []
    assert lines.unreadable_reason() is None


def test_lines_that_are_not_json_objects_are_numbered_as_in_the_file() -> None:
    lines = split_json_lines(['{"a": 1}', "", '{"b": ', "[1]", "null", '{"c": 3}'])
    assert lines.records == [{"a": 1}, {"c": 3}]
    assert lines.unreadable == [3, 4, 5]
    assert lines.unreadable_reason() == (
        "3 of 5 lines could not be read as JSON records (lines 3, 4, 5)"
    )


def test_one_unreadable_line_reads_in_the_singular() -> None:
    lines = split_json_lines(['{"a": 1}', "nope"])
    assert lines.unreadable_reason() == ("1 of 2 lines could not be read as JSON records (line 2)")


def test_a_long_list_of_lines_is_cut() -> None:
    lines = split_json_lines(["nope"] * 8)
    assert lines.unreadable_reason() == (
        "8 of 8 lines could not be read as JSON records (lines 1, 2, 3, 4, 5 and 3 more)"
    )
