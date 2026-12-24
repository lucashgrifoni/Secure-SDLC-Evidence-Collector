"""Keep the exit code of a command when nobody can read its stderr.

Python exits 120 when it cannot flush stderr at the end, and Rich exits 1 when a pipe
has no reader. Both took the place of the exit code of the command, and 1 is the code
of a ``conditional`` verdict.
"""

from __future__ import annotations

import contextlib
import os
import sys
from typing import Any, TextIO, cast


class _OptionalStream:
    """``stream``, with the text that it cannot take dropped."""

    def __init__(self, stream: TextIO | None) -> None:
        # Python has no stream at all when the caller closed the descriptor (`2>&-`).
        # The null device stays open until the process ends, as stderr does.
        self._stream = stream or open(  # noqa: SIM115
            os.devnull, "w", encoding="utf-8", errors="replace"
        )

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)

    def write(self, text: str) -> int:
        with contextlib.suppress(OSError):
            self._stream.write(text)
        return len(text)

    def flush(self) -> None:
        with contextlib.suppress(OSError):
            self._stream.flush()


def make_stderr_optional() -> None:
    """Let ``sys.stderr`` fail without a consequence for the command."""
    if not isinstance(sys.stderr, _OptionalStream):
        sys.stderr = cast(TextIO, _OptionalStream(sys.stderr))
