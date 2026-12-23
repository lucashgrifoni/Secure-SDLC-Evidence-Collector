"""``sdlc-evidence schema`` — dump the bundle JSON Schema."""

from __future__ import annotations

import errno
import json
from pathlib import Path
from typing import Annotated

import typer

from evidence_collector.cli._logging import emit_event
from evidence_collector.cli._state import console, is_json_logs
from evidence_collector.cli._text import escape
from evidence_collector.exporters._atomic import ensure_directory, long_paths_explained
from evidence_collector.schema import bundle_json_schema_text


def register(app: typer.Typer) -> None:
    """Attach the ``schema`` command to ``app``."""

    @app.command("schema")
    def cmd_schema(
        output_path: Annotated[
            Path | None,
            typer.Option("--output", help="Write JSON Schema to this file instead of stdout"),
        ] = None,
    ) -> None:
        """Emit the self-describing JSON Schema for EvidenceBundle ($schema + $id)."""
        text = bundle_json_schema_text()
        if output_path is None:
            # ``text`` already ends with a newline; do not add another.
            if is_json_logs():
                emit_event("schema_emitted", schema=json.loads(text))
            else:
                typer.echo(text, nl=False)
            return
        if output_path.is_dir():
            raise IsADirectoryError(
                errno.EISDIR, "Output path exists as a directory", str(output_path)
            )
        ensure_directory(output_path.parent)
        # Force LF so the artifact is byte-identical regardless of the OS that
        # generated it (the committed contract + its freshness gate depend on
        # this; Windows would otherwise translate \n to \r\n).
        with long_paths_explained("it"):
            output_path.write_text(text, encoding="utf-8", newline="\n")
        if is_json_logs():
            emit_event("schema_emitted", output=str(output_path))
        else:
            console.print(
                f"[output]EvidenceBundle JSON Schema[/output] → {escape(str(output_path))}"
            )
