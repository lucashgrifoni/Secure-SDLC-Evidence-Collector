"""``--strict-inputs``, shared by ``run``, ``collect`` and ``evaluate``."""

from __future__ import annotations

from typing import Annotated, NoReturn

import typer

from evidence_collector.application.strict_inputs import UnusedInputs
from evidence_collector.cli._errors import report_error
from evidence_collector.cli._exit_codes import EXIT_INPUT_ERROR
from evidence_collector.cli._render import render_unused_inputs

StrictInputs = Annotated[
    bool,
    typer.Option(
        "--strict-inputs",
        help=(
            "Exit 3 and write nothing when an input is not evidence for this release: a "
            "file no parser recognises, a file or directory that cannot be read, or a "
            "file made for another commit. Without it they are reported and the command "
            "goes on."
        ),
    ),
]


def stop_on_unused_inputs(inputs: UnusedInputs, *, event: str, output: str) -> NoReturn:
    """Name the inputs, say that ``output`` was not written, and exit 3."""
    render_unused_inputs(inputs)
    report_error(f"--strict-inputs: {inputs}; no {output} was written", event=event)
    raise typer.Exit(code=EXIT_INPUT_ERROR)
