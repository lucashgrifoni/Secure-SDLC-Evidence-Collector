"""Compact errors shared by command handlers and the entrypoint."""

from __future__ import annotations

from pydantic import ValidationError
from rich.console import Console
from rich.traceback import Traceback

from evidence_collector.cli._logging import emit_event
from evidence_collector.cli._state import is_json_logs
from evidence_collector.cli._text import guarded, plain
from evidence_collector.cli._theme import install
from evidence_collector.parsers._common import ParseError, describe_failure

error_console = install(Console(file=guarded("stderr"), emoji=False))


def error_detail(exc: BaseException) -> str:
    """Describe validation errors without input dumps or documentation URLs.

    A parser error caused by a pydantic error is reported as that error alone;
    callers that need the file name add it (see ``exceptions validate``).
    """
    if isinstance(exc, ParseError) and isinstance(exc.__cause__, ValidationError):
        exc = exc.__cause__
    return describe_failure(exc)


def report_error(
    message: str,
    exc: BaseException | None = None,
    *,
    event: str = "command_failed",
    **fields: object,
) -> None:
    """Emit one NDJSON event on stdout or one plain error line on stderr."""
    detail = f"{message}: {error_detail(exc)}" if exc is not None else message
    detail = " ".join(detail.splitlines())
    if is_json_logs():
        emit_event(event, reason=detail, **fields)
    else:
        error_console.print(plain(detail), markup=False, highlight=False, soft_wrap=True)


def print_traceback(exc: BaseException) -> None:
    """Print the traceback of ``exc`` on stderr. The messages in it can quote an input."""
    trace = Traceback.extract(type(exc), exc, exc.__traceback__)
    for stack in trace.stacks:
        stack.exc_value = "\n".join(plain(line) for line in stack.exc_value.splitlines())
    error_console.print(Traceback(trace))
