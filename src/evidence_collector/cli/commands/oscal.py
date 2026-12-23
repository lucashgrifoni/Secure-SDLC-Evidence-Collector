"""``sdlc-evidence oscal`` — render OSCAL Catalog or Assessment Results JSON."""

from __future__ import annotations

import json
import logging
import os
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer

from evidence_collector.cli._bundle_io import load_bundle_or_exit
from evidence_collector.cli._errors import report_error
from evidence_collector.cli._exit_codes import EXIT_INPUT_ERROR
from evidence_collector.cli._logging import emit_event
from evidence_collector.cli._state import console, is_json_logs
from evidence_collector.cli._text import escape
from evidence_collector.exporters._atomic import write_atomic

logger = logging.getLogger(__name__)


class OscalKind(StrEnum):
    """Which OSCAL model to emit."""

    catalog = "catalog"
    assessment_results = "assessment-results"


def register(app: typer.Typer) -> None:
    """Attach the ``oscal`` command to ``app``."""

    @app.command("oscal")
    def cmd_oscal(
        output_path: Annotated[
            Path | None,
            typer.Option(
                "--output",
                help="Write OSCAL JSON to this file instead of stdout.",
            ),
        ] = None,
        catalog_path: Annotated[
            # str, not Path: Path drops a leading ./, which the bundled-catalog
            # fallback needs to tell an explicit local path from a bare name.
            str | None,
            typer.Option(
                "--catalog",
                help="Override the default control catalog YAML (catalog kind only).",
            ),
        ] = None,
        kind: Annotated[
            OscalKind,
            typer.Option(
                "--kind",
                "-k",
                case_sensitive=False,
                help=(
                    "Which OSCAL model to emit. `catalog` (default) renders "
                    "the control catalog. `assessment-results` renders the "
                    "per-release evaluations from a bundle.json and requires "
                    "`--bundle`."
                ),
            ),
        ] = OscalKind.catalog,
        bundle_path: Annotated[
            Path | None,
            typer.Option(
                "--bundle",
                help=(
                    "Path to bundle.json for the `assessment-results` kind. "
                    "Ignored when `--kind catalog`."
                ),
                exists=False,
            ),
        ] = None,
    ) -> None:
        """Render the control catalog or assessment results as OSCAL 1.1.x JSON.

        `--kind catalog` (default) emits the built-in control catalog, or the
        file passed with `--catalog`. Its `last-modified` is the current time,
        or the time in the SOURCE_DATE_EPOCH variable.

        `--kind assessment-results --bundle bundle.json` emits the OSCAL
        Assessment Results document that maps the bundle's control
        evaluations to OSCAL findings and observations. Its required
        `import-ap` resolves to a minimal assessment plan generated from the
        same bundle, embedded as base64 in back-matter.
        """
        if kind is OscalKind.catalog:
            from evidence_collector.controls.catalog import catalog_with_provenance
            from evidence_collector.exporters.oscal import (
                OscalControlTokenCollisionError,
                export_oscal_catalog,
            )

            controls, ref = catalog_with_provenance(catalog_path)
            try:
                catalog = export_oscal_catalog(controls, ref, _source_date())
            except OscalControlTokenCollisionError as exc:
                report_error("Cannot render the catalog as OSCAL", exc, event="oscal_failed")
                raise typer.Exit(code=EXIT_INPUT_ERROR) from exc
            payload = json.dumps(catalog, indent=2, sort_keys=True, ensure_ascii=False)
            source = [Path(catalog_path)] if catalog_path is not None else []
            _write_or_echo(payload, output_path, label="OSCAL Catalog", inputs=source)
            return

        if bundle_path is None:
            report_error("--bundle is required for --kind assessment-results", event="oscal_failed")
            raise typer.Exit(code=EXIT_INPUT_ERROR)

        from evidence_collector.exporters.oscal import (
            OscalControlTokenCollisionError,
            export_oscal_assessment_results,
        )

        bundle = load_bundle_or_exit(bundle_path, event="oscal_failed")
        try:
            results = export_oscal_assessment_results(bundle)
        except OscalControlTokenCollisionError as exc:
            report_error("Cannot render the bundle as OSCAL", exc, event="oscal_failed")
            raise typer.Exit(code=EXIT_INPUT_ERROR) from exc
        payload = json.dumps(results, indent=2, sort_keys=True, ensure_ascii=False)
        _write_or_echo(payload, output_path, label="OSCAL Assessment Results", inputs=[bundle_path])


def _source_date() -> datetime | None:
    """The date in SOURCE_DATE_EPOCH, which a reproducible build sets, or None."""
    value = os.environ.get("SOURCE_DATE_EPOCH")
    if not value:
        return None
    try:
        return datetime.fromtimestamp(int(value), tz=UTC)
    except (OSError, OverflowError, ValueError):
        logger.warning(
            "SOURCE_DATE_EPOCH is not a time in seconds since 1970; the catalog has the current one"
        )
        return None


def _write_or_echo(
    payload: str, output_path: Path | None, *, label: str, inputs: list[Path]
) -> None:
    if output_path is None:
        if is_json_logs():
            emit_event("oscal_emitted", kind=label, document=json.loads(payload))
        else:
            typer.echo(payload)
        return
    write_atomic(output_path, payload + "\n", inputs=inputs)
    if is_json_logs():
        emit_event("oscal_emitted", kind=label, output=str(output_path))
    else:
        console.print(f"[output]{label}[/output] → {escape(str(output_path))}")
