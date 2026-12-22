"""What the CLI does to text from an input before it prints it."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

from evidence_collector.cli._text import escape, guarded, json_line, plain
from tests.conftest import unsafe_characters


@pytest.mark.parametrize(
    "text",
    [
        "Lucía Ação 日本語 العربية",
        "\N{WOMAN}\N{ZERO WIDTH JOINER}\N{PERSONAL COMPUTER} ✓ → €",
        "tab\tseparated",
        r"C:\new\x1b\table",
        "std::vector, ::1, arn:aws:iam::123456789012:role/release",
        "## Unreleased ## [4.3.4] C# #12 a##b",
    ],
    ids=["letters", "symbols", "tab", "backslashes", "colons", "hashes"],
)
def test_readable_text_is_shown_as_it_is(text: str) -> None:
    assert plain(text) == text
    assert escape(text) == text


def test_every_unsafe_character_is_spelled_out_and_no_other() -> None:
    every = "".join(map(chr, range(sys.maxunicode + 1)))

    changed = {char for char in every if plain(char) != char}

    assert changed == unsafe_characters(every)
    assert unsafe_characters("".join(map(plain, changed))) == set()


def test_markup_and_control_characters_are_both_escaped() -> None:
    assert escape("[red]a\x1b[0m\n[/red]") == "\\[red]a\\x1b[0m\\n\\[/red]"


@pytest.mark.parametrize(
    ("command", "shown"),
    [
        ("a ##[error]x", r"a \x23#[error]x"),
        ("a ##VSO[task.setvariable variable=a]x", r"a \x23#VSO[task.setvariable variable=a]x"),
        ("###[error]x", r"#\x23#[error]x"),
    ],
    # Named, because pytest prints the ids and the runner of this test would execute them.
    ids=["github", "azure", "three-hashes"],
)
def test_a_command_in_brackets_is_broken_in_every_output(command: str, shown: str) -> None:
    assert plain(command) == shown

    line = json_line({"reason": command})

    assert command not in line
    assert json.loads(line) == {"reason": command}


def test_no_written_line_starts_with_a_command(capsys: pytest.CaptureFixture[str]) -> None:
    guarded("stdout").write("::error::a\n\n \t\u3000::error::b\nstd::vector ::error::c\n:d\n")

    assert capsys.readouterr().out == (
        "\\x3a:error::a\n\n \t\u3000\\x3a:error::b\nstd::vector ::error::c\n:d\n"
    )


def test_the_cli_escapes_through_one_function() -> None:
    """`rich.markup.escape` leaves control characters in, so nothing else may use it."""
    cli = Path("src/evidence_collector/cli")

    importers = [
        path.relative_to(cli).as_posix()
        for path in cli.rglob("*.py")
        if re.search(
            r"^from rich\.markup import|^import rich\.markup", path.read_text("utf-8"), re.M
        )
    ]

    assert importers == ["_text.py"]
