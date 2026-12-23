"""Text from an input, ready for the terminal and for the log of a CI job.

A waiver, a scanner report or a file name can hold any character. An escape
sequence clears a line or changes its colour, a line break starts a line of its
own, and a direction mark shows the text in another order.

A CI runner also executes part of what a step prints: `##[error]` anywhere in a
line and `::error::` at the start of one in GitHub Actions, and
`##vso[task.setvariable ...]` anywhere in a line in Azure DevOps.
"""

from __future__ import annotations

import json
import re
import sys
from typing import IO, Any, Literal, cast

from rich.markup import escape as _escape_markup

from evidence_collector.text import well_formed

# Control characters except the tab, line and paragraph separators, the marks
# that override the direction of the text, and half of a surrogate pair, which
# no terminal encoding accepts.
_UNSAFE = (
    *range(0x00, 0x09),
    *range(0x0A, 0x20),
    *range(0x7F, 0xA0),
    0x2028,
    0x2029,
    *range(0x202A, 0x202F),
    *range(0x2066, 0x206A),
    *range(0xD800, 0xE000),
)
_SPELLED_OUT = {code: chr(code).encode("unicode_escape").decode("ascii") for code in _UNSAFE}
_JSON_ESCAPES = {code: f"\\u{code:04x}" for code in _UNSAFE}
# The first character of `##[error]` and `##vso[...]`.
_COMMAND = re.compile(r"#(?=#[a-z]*\[)", re.IGNORECASE)
_LINE_COMMAND = re.compile(r"^([^\S\n]*):(?=:)", re.MULTILINE)


def plain(text: str) -> str:
    """``text`` on one line, with each unsafe character spelled out: ``\\x1b``, ``\\n``."""
    return _COMMAND.sub(r"\\x23", text.translate(_SPELLED_OUT))


def escape(text: str) -> str:
    """``text`` for a string with Rich markup, shown as it is."""
    return _escape_markup(plain(text))


def json_line(payload: dict[str, object]) -> str:
    """``payload`` as one line of JSON: unsafe characters escaped, other text unchanged."""
    line = well_formed(json.dumps(payload, ensure_ascii=False, sort_keys=True))
    return _COMMAND.sub(r"\\u0023", line.translate(_JSON_ESCAPES))


def guarded(name: Literal["stdout", "stderr"]) -> IO[str]:
    """``sys.stdout`` or ``sys.stderr`` for a console, with no line that starts with ``::``.

    Rich wraps and pads the text, so what a line starts with is known only when
    it is written.
    """
    return cast(IO[str], _GuardedStream(name))


class _GuardedStream:
    def __init__(self, name: str) -> None:
        self._name = name

    def __getattr__(self, attribute: str) -> Any:
        # Looked up at each use: a test or a caller can replace the stream.
        return getattr(getattr(sys, self._name), attribute)

    def write(self, text: str) -> None:
        getattr(sys, self._name).write(_LINE_COMMAND.sub(r"\1\\x3a", text))
