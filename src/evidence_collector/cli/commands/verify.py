"""``sdlc-evidence verify`` — recompute a bundle's structural SHA-256.

The collector ships a deterministic ``bundle.json`` per release. Once
downstream consumers receive that file (via release artefact, OCI
attestation, OSCAL pipeline, etc.) they need a way to confirm the file
they have is structurally identical to the one the producer signed.

The ``verify`` command does exactly that: it strips the documented
volatile fields, recomputes the structural SHA-256 and prints it. When
the user passes ``--expected SHA``, the command also exits with code 2
on drift so it can be wired into CI as a hard gate. ``--reports`` does
the same for the two reports next to the bundle, which people read, and
``--artifact-root`` for the files that the evidence was collected from.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from functools import partial
from pathlib import Path
from typing import Annotated, Any

import typer

from evidence_collector.application.artifact_check import check_artifacts, is_changed
from evidence_collector.application.consistency import find_inconsistencies
from evidence_collector.application.integrity import structural_sha256
from evidence_collector.cli._bundle_io import load_bundle_or_exit, read_bundle_or_exit
from evidence_collector.cli._errors import error_console, report_error
from evidence_collector.cli._exit_codes import EXIT_INPUT_ERROR
from evidence_collector.cli._logging import emit_event
from evidence_collector.cli._state import console, is_json_logs
from evidence_collector.cli._text import escape
from evidence_collector.domain.models import CollectionError, EvidenceBundle
from evidence_collector.exporters.report_set import (
    REPORT_RENDERERS,
    ReportCheck,
    ReportState,
    check_reports,
)

_NOTHING_COMPARED = (
    "Nothing was compared: this is the digest of the bundle as it is now. To check the "
    "bundle, pass --expected with the digest that you got from its producer."
)


@dataclass
class _Artifacts:
    """The files that the evidence was collected from, compared with the bundle."""

    evidence_count: int
    errors: list[CollectionError]
    not_checked: list[str]

    def exit_code(self) -> int:
        if any(map(is_changed, self.errors)):
            return 2
        nothing_compared = len(self.not_checked) == self.evidence_count
        return EXIT_INPUT_ERROR if self.errors or nothing_compared else 0


@dataclass
class _Checks:
    """What the options asked for besides the digest. ``None`` is a check not asked for."""

    reports: list[ReportCheck] | None = None
    problems: list[str] | None = None
    artifacts: _Artifacts | None = None
    warning: str | None = None

    def exit_code(self) -> int:
        codes = {2} if self.problems else {0}
        if self.reports is not None:
            codes.add(_reports_exit_code(self.reports))
        if self.artifacts is not None:
            codes.add(self.artifacts.exit_code())
        return 2 if 2 in codes else max(codes)

    def fields(self) -> dict[str, Any]:
        """The results as fields of the NDJSON event."""
        fields: dict[str, Any] = {}
        if self.reports is not None:
            fields["reports"] = [asdict(check) for check in self.reports]
        if self.problems is not None:
            fields["inconsistencies"] = self.problems
        if self.artifacts is not None:
            fields["artifacts"] = {
                "evidence_count": self.artifacts.evidence_count,
                "mismatches": [error.model_dump() for error in self.artifacts.errors],
                "not_checked": self.artifacts.not_checked,
            }
        if self.warning is not None:
            fields["warnings"] = [self.warning]
        return fields

    def print(self) -> None:
        if self.reports is not None:
            _print_reports(self.reports)
        if self.problems is not None:
            _print_consistency(self.problems)
        if self.artifacts is not None:
            _print_artifacts(self.artifacts)
        if self.warning is not None:
            error_console.print(f"[status.warn]{self.warning}[/status.warn]", soft_wrap=True)


def register(app: typer.Typer) -> None:
    """Attach the ``verify`` command to ``app``."""

    @app.command("verify")
    def cmd_verify(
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
                help="Path to the bundle.json to verify",
            ),
        ],
        expected: Annotated[
            str | None,
            typer.Option(
                "--expected",
                help=(
                    "Expected structural SHA-256: 64 hexadecimal characters, "
                    "optionally prefixed with 'sha256:' (case-insensitive). "
                    "Exits 0 on match, 2 on mismatch and 3 for a malformed pin. "
                    "The digest leaves out the bundle id and the dates."
                ),
            ),
        ] = None,
        reports: Annotated[
            bool,
            typer.Option(
                "--reports",
                help=(
                    "Also compare the report.md and summary.html next to the bundle with "
                    "what this bundle renders. Exits 2 when one is not the report of the "
                    "bundle, and 3 when there is none or another version wrote it differently."
                ),
            ),
        ] = False,
        consistency: Annotated[
            bool,
            typer.Option(
                "--consistency",
                help=(
                    "Also check that the summary, gaps and verdict follow from the control "
                    "evaluations and the evidence in the bundle. Exits 2 when they do not."
                ),
            ),
        ] = False,
        artifact_root: Annotated[
            Path | None,
            typer.Option(
                "--artifact-root",
                help=(
                    "Also compare the files that the evidence was collected from, below this "
                    "directory, with the SHA-256 that the bundle has for each. Exits 2 when "
                    "one changed, and 3 when one is missing or none can be compared."
                ),
            ),
        ] = None,
    ) -> None:
        """Recompute the structural SHA-256 of a bundle.json.

        Without `--expected`, prints the digest and exits 0: nothing is compared.
        With `--expected`, exits 0 on match and 2 on drift.
        With `--reports`, also checks the reports next to the bundle.
        With `--consistency`, also checks that the parts of the bundle agree.
        With `--artifact-root`, also checks the files it was made from.
        Malformed JSON or unreadable files exit with code 3.
        """
        expected_norm = expected.strip().lower() if expected is not None else None
        if expected_norm is not None:
            expected_norm = expected_norm.removeprefix("sha256:")
        if expected_norm is not None and re.fullmatch(r"[0-9a-f]{64}", expected_norm) is None:
            report_error(
                "--expected must contain exactly 64 hexadecimal SHA-256 characters, "
                "optionally prefixed with sha256:",
                event="verify_failed",
                bundle=str(bundle_path),
            )
            raise typer.Exit(code=EXIT_INPUT_ERROR)
        actual = read_bundle_or_exit(
            bundle_path, partial(structural_sha256, validate_schema=True), event="verify_failed"
        )

        checks = _Checks()
        if reports or consistency or artifact_root is not None:
            bundle = load_bundle_or_exit(bundle_path, event="verify_failed")
            if reports:
                checks.reports = _check_reports_or_exit(bundle, bundle_path)
            if consistency:
                checks.problems = find_inconsistencies(bundle)
            if artifact_root is not None:
                errors, not_checked = check_artifacts(bundle.evidence, artifact_root)
                checks.artifacts = _Artifacts(len(bundle.evidence), errors, not_checked)
        elif expected is None:
            checks.warning = _NOTHING_COMPARED
        fields = checks.fields()

        if expected is None:
            if is_json_logs():
                emit_event("verify_computed", bundle=str(bundle_path), sha256=actual, **fields)
            else:
                console.print(actual)
                checks.print()
            raise typer.Exit(code=checks.exit_code())

        match = actual == expected_norm
        if is_json_logs():
            emit_event(
                "verify_result",
                bundle=str(bundle_path),
                sha256=actual,
                expected=expected_norm,
                match=match,
                **fields,
            )
        else:
            if match:
                console.print(f"[status.ok]match[/status.ok] · {actual}")
            else:
                console.print(
                    f"[status.bad]drift[/status.bad] · actual={actual} · expected={expected_norm}"
                )

            checks.print()

        raise typer.Exit(code=checks.exit_code() if match else 2)


def _check_reports_or_exit(bundle: EvidenceBundle, bundle_path: Path) -> list[ReportCheck]:
    try:
        checked = check_reports(bundle, bundle_path.parent)
    except OSError as exc:
        report_error(
            f"Could not read the reports next to {bundle_path}",
            exc,
            event="verify_failed",
            bundle=str(bundle_path),
            error_type=type(exc).__name__,
        )
        raise typer.Exit(code=EXIT_INPUT_ERROR) from exc
    if not checked:
        report_error(
            f"--reports found no {' or '.join(REPORT_RENDERERS)} next to {bundle_path}",
            event="verify_failed",
            bundle=str(bundle_path),
        )
        raise typer.Exit(code=EXIT_INPUT_ERROR)
    return checked


def _reports_exit_code(checked: list[ReportCheck]) -> int:
    states = {check.state for check in checked}
    if ReportState.MISMATCH in states:
        return 2
    return EXIT_INPUT_ERROR if ReportState.NOT_COMPARED in states else 0


def _print_artifacts(artifacts: _Artifacts) -> None:
    if artifacts.exit_code() == 0:
        checked = artifacts.evidence_count - len(artifacts.not_checked)
        console.print(
            f"artifacts: [status.ok]match[/status.ok] · {checked} of "
            f"{artifacts.evidence_count} evidence records",
            soft_wrap=True,
        )
    for error in artifacts.errors:
        style, state = ("bad", "changed") if is_changed(error) else ("warn", "not compared")
        console.print(
            f"[status.{style}]{state}[/status.{style}] · {escape(error.path)}: "
            f"{escape(error.reason)}",
            soft_wrap=True,
        )
    for evidence_id in artifacts.not_checked:
        console.print(
            f"[status.warn]not compared[/status.warn] · evidence {escape(evidence_id)} "
            "names no file with a SHA-256",
            soft_wrap=True,
        )


def _print_consistency(problems: list[str]) -> None:
    if not problems:
        console.print("consistency: [status.ok]the parts of the bundle agree[/status.ok]")
    for problem in problems:
        console.print(f"[status.bad]inconsistent[/status.bad] · {escape(problem)}", soft_wrap=True)


def _print_reports(checked: list[ReportCheck]) -> None:
    for check in checked:
        console.print(f"{check.file}: {_describe(check)}")


def _describe(check: ReportCheck) -> str:
    if check.state is ReportState.MATCH:
        return "[status.ok]match[/status.ok]"
    if check.state is ReportState.MISMATCH:
        return "[status.bad]mismatch[/status.bad] · this bundle does not render it"
    reason = (
        f"version {check.version} wrote it; run verify --reports with that version"
        if check.version
        else "it names no collector version, so 4.3 or older wrote it, or someone changed it"
    )
    return f"[status.warn]not compared[/status.warn] · {reason}"
