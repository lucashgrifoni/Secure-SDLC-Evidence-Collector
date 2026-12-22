"""``sdlc-evidence guac`` — emit a GUAC-collector container for a bundle (T6.9).

Reads an existing bundle.json and writes a JSON container: a thin
projection of the bundle (one entry per evidence, labelled with its
file format). GUAC does not read the container itself; it says which
files are SBOMs and in-toto attestations, the formats
``guacone collect files`` ingests. See docs/guac.md.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer

from evidence_collector.cli._bundle_io import load_bundle_or_exit
from evidence_collector.cli._logging import emit_event
from evidence_collector.cli._state import console, is_json_logs
from evidence_collector.cli._text import escape
from evidence_collector.exporters._atomic import write_atomic
from evidence_collector.exporters.guac import build_guac_collection


def register(app: typer.Typer) -> None:
    """Attach the ``guac`` command to ``app``."""

    @app.command("guac")
    def cmd_guac(
        bundle_path: Annotated[
            Path,
            typer.Argument(
                # No exists=True: Click validates it BEFORE the command body and
                # raises UsageError -> exit 2, the not_ready code. The body below
                # already catches OSError and exits EXIT_INPUT_ERROR, which is what
                # the README promises for every input failure.
                metavar="BUNDLE_PATH",
                file_okay=True,
                dir_okay=False,
                readable=True,
                help="Path to the bundle.json to index for GUAC ingestion.",
            ),
        ],
        output: Annotated[
            Path,
            typer.Option(
                "--output",
                "-o",
                help="Where to write the GUAC collection JSON.",
            ),
        ] = Path("guac.json"),
    ) -> None:
        """Translate BUNDLE_PATH into a GUAC-collector container."""
        bundle = load_bundle_or_exit(bundle_path, event="guac_failed")

        document = build_guac_collection(bundle)
        text = json.dumps(document, indent=2, sort_keys=False)
        write_atomic(output, text, inputs=[bundle_path])

        if is_json_logs():
            emit_event(
                "guac_emitted",
                bundle=str(bundle_path),
                output=str(output),
                documents=len(document.get("documents", [])),
            )
        else:
            console.print(
                f"[output]GUAC collection[/output] · {len(document.get('documents', []))} "
                f"document(s) → {escape(str(output))}"
            )
