"""Load the bundle a command was given, or say why it cannot be used and exit 3."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import typer
from pydantic import ValidationError

from evidence_collector.application.bundle_file import load_bundle
from evidence_collector.cli._errors import report_error
from evidence_collector.cli._exit_codes import EXIT_INPUT_ERROR, UNREADABLE_INPUT
from evidence_collector.domain.models import EvidenceBundle


def read_bundle_or_exit[T](path: Path, read: Callable[[Path], T], *, event: str) -> T:
    """Return ``read(path)``; on failure report one ``event`` and exit 3.

    Every command that takes a bundle fails through here, so the message, the
    event keys (``bundle``, ``error_type``, ``reason``) and the exit code are
    the same whichever command met the file first.
    """
    error: Exception
    try:
        return read(path)
    # ValidationError is a ValueError, which UNREADABLE_INPUT covers: it has to
    # come first, or a schema mismatch is reported as an unreadable file.
    except ValidationError as exc:
        message, error = f"Bundle {path} does not match the current schema", exc
    except UNREADABLE_INPUT as exc:
        message, error = f"Could not read {path}", exc
    report_error(message, error, event=event, bundle=str(path), error_type=type(error).__name__)
    raise typer.Exit(code=EXIT_INPUT_ERROR) from error


def load_bundle_or_exit(path: Path, *, event: str) -> EvidenceBundle:
    """Return the validated bundle at ``path``, or report ``event`` and exit 3."""
    return read_bundle_or_exit(path, load_bundle, event=event)
