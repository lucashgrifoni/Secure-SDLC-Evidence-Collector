"""``sdlc-evidence pack`` — keep a bundle with the files that its evidence came from.

The archive is a plain tar that any tool can extract. ``sha256sum -c`` and
``verify`` check the extracted files, so no command here reads an archive.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Annotated, Any, NoReturn

import typer

from evidence_collector.application.artifact_check import (
    check_artifacts,
    is_mismatch,
    recorded_artifacts,
)
from evidence_collector.application.bundle_file import read_bundle_file
from evidence_collector.application.evidence_pack import Release, can_be_packed, write_pack
from evidence_collector.cli._bundle_io import read_bundle_or_exit
from evidence_collector.cli._errors import error_console, error_detail, report_error
from evidence_collector.cli._exit_codes import EXIT_INPUT_ERROR
from evidence_collector.cli._logging import emit_event, without_collector_warnings
from evidence_collector.cli._state import console, is_json_logs
from evidence_collector.cli._text import escape
from evidence_collector.domain.models import EvidenceBundle
from evidence_collector.exporters.report_set import ReportState, check_report, read_reports
from evidence_collector.parsers._common import ParseError

_LEFT_OUT = (
    "To pack a file that was left out, name it with --include. On the extracted files, "
    "verify --artifact-root exits 3 while one is missing."
)


def register(app: typer.Typer) -> None:
    """Attach the ``pack`` command to ``app``."""

    @app.command("pack")
    def cmd_pack(
        bundle_path: Annotated[
            Path,
            typer.Argument(
                # No exists=True: see the same argument of `verify`.
                metavar="BUNDLE_PATH",
                file_okay=True,
                dir_okay=False,
                readable=True,
                help="Path to the bundle.json to pack.",
            ),
        ],
        output: Annotated[
            Path, typer.Option("--output", "-o", help="Where to write the archive.")
        ] = Path("release-evidence.tar"),
        artifact_root: Annotated[
            Path,
            typer.Option(
                "--artifact-root",
                help="Directory that the artifact paths in the bundle start from.",
            ),
        ] = Path(),
        include: Annotated[
            list[str] | None,
            typer.Option(
                "--include",
                help=(
                    "Pack this file although it can quote a secret. Takes the path that the "
                    "bundle has for it. Can be passed multiple times."
                ),
            ),
        ] = None,
    ) -> None:
        """Write one tar with a bundle, its reports and the files its evidence came from.

        Prints the SHA-256 of the archive. The same files give the same archive.
        A report that can quote a secret is left out and named: one of a secret scan
        that is not clean, one where a rule about secrets found something or a test
        about them failed, and one with results from an unknown scanner. So is an
        attestation of an unknown type, and a file that the collector could not read in full.
        The other files are packed as they are.
        Exits 2 when a file is not the one that was collected or a report is not the
        one of the bundle, and 3 when a file is missing. Both write nothing.
        """
        source = read_bundle_or_exit(bundle_path, read_bundle_file, event="pack_failed")
        raw_files, not_checked = recorded_artifacts(source.bundle.evidence)
        if not raw_files:
            _fail(
                bundle_path,
                "The bundle names no file with a SHA-256, so there is nothing to pack with it",
            )
        if refused := [path for path in raw_files if not can_be_packed(path)]:
            _fail(
                bundle_path,
                f"{refused[0]} cannot be a path in the archive: it is absolute, it is outside the "
                "directory the bundle was made in, it has a backslash or a control character, or "
                "it is not in its shortest form. Make the bundle again with --artifact-root, "
                "and with no .. in the paths of its inputs",
            )
        wanted = set(include or ())
        if unknown := sorted(wanted - raw_files.keys()):
            _fail(bundle_path, f"--include {unknown[0]} is not the path of a file in the bundle")

        try:
            reports = read_reports(bundle_path.parent)
            not_compared = _compare(bundle_path, source.bundle, reports, artifact_root)
            release = Release(bundle_path, source, reports, artifact_root, raw_files)
            with without_collector_warnings():
                pack = write_pack(output, release, wanted)
        except (OSError, ParseError) as exc:
            reason = f"No archive was written. {error_detail(exc)}"
            _fail(bundle_path, reason, error_type=type(exc).__name__)

        notes = {**pack.notes, **({"not_compared": not_compared} if not_compared else {})}
        warning = (
            f"Packed as they were collected: {pack.raw_files} file(s). Such a file can quote "
            "source code, environment values, build arguments or requests."
            if pack.raw_files
            else None
        )
        if is_json_logs():
            emit_event(
                "pack_written",
                bundle=str(bundle_path),
                output=str(output),
                sha256=pack.sha256,
                files=pack.files,
                not_checked=not_checked,
                **notes,
                **({"warnings": [warning]} if warning else {}),
            )
        else:
            console.print(pack.sha256, soft_wrap=True)
            _print_notes(f"{pack.files} files → {output}", notes, len(not_checked))
            if warning:
                error_console.print(f"[status.warn]{warning}[/status.warn]", soft_wrap=True)


def _fail(bundle_path: Path, message: str, code: int = EXIT_INPUT_ERROR, **fields: Any) -> NoReturn:
    report_error(message, event="pack_failed", bundle=str(bundle_path), **fields)
    raise typer.Exit(code=code)


def _compare(
    bundle_path: Path, bundle: EvidenceBundle, reports: Mapping[str, bytes], artifact_root: Path
) -> list[dict[str, Any]]:
    """Exit unless the files are the ones of the bundle. Return the reports nobody can compare."""
    by_state: dict[ReportState, list[dict[str, Any]]] = {state: [] for state in ReportState}
    for name, content in reports.items():
        check = check_report(bundle, name, content)
        by_state[check.state].append({"path": name, "reason": check.reason})
    wrong = by_state[ReportState.MISMATCH]
    errors, _ = check_artifacts(bundle.evidence, artifact_root)
    if mismatches := [*(error.model_dump() for error in errors), *wrong]:
        listed = "; ".join(f"{file['path']}: {file['reason']}" for file in mismatches)
        _fail(
            bundle_path,
            f"No archive was written. {listed}",
            2 if wrong or any(map(is_mismatch, errors)) else EXIT_INPUT_ERROR,
            mismatches=mismatches,
        )
    return by_state[ReportState.NOT_COMPARED]


def _print_notes(packed: str, notes: Mapping[str, list[dict[str, Any]]], without_file: int) -> None:
    """Say what is in the archive on stderr. A script reads the digest from stdout."""
    lines = [f"[output]pack[/output] · {escape(packed)}"]
    if without_file:
        lines.append(
            f"[status.warn]not packed[/status.warn] · {without_file} evidence record(s) name "
            "no file with a SHA-256"
        )
    for note in ("not_compared", "included", "left_out"):
        lines += [
            f"[status.warn]{note.replace('_', ' ')}[/status.warn] · "
            f"{escape(file['path'])}: {file['reason']}"
            for file in notes.get(note, [])
        ]
    if notes["left_out"]:
        lines.append(_LEFT_OUT)
    for line in lines:
        error_console.print(line, soft_wrap=True)
