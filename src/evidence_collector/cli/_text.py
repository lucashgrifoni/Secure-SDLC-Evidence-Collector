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

_UNSAFE = re.compile(
    # Control characters except the tab, line and paragraph separators, and the
    # marks that override the direction of the text.
    "[\x00-\x08\x0a-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]"
    # The first character of `##[error]` and `##vso[...]`.
    r"|#(?=#[a-z]*\[)",
    re.IGNORECASE,
)
_LINE_COMMAND = re.compile(r"^([^\S\n]*):(?=:)", re.MULTILINE)


def plain(text: str) -> str:
    """``text`` on one line, with each unsafe character spelled out: ``\\x1b``, ``\\n``."""
    return _UNSAFE.sub(_spelled_out, text)


def escape(text: str) -> str:
    """``text`` for a string with Rich markup, shown as it is."""
    return _escape_markup(plain(text))


def json_line(payload: dict[str, object]) -> str:
    """``payload`` as one line of JSON: unsafe characters escaped, values unchanged."""
    line = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    return _UNSAFE.sub(lambda match: f"\\u{ord(match[0]):04x}", line)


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


def _spelled_out(match: re.Match[str]) -> str:
    char = match[0]
    return r"\x23" if char == "#" else char.encode("unicode_escape").decode("ascii")
