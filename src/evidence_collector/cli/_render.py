"""Rich rendering helpers shared across commands.

Each helper checks :func:`is_json_logs` and either emits NDJSON via
``emit_event`` or renders a Rich table. Keeping these in one place means
the human and machine-readable surfaces stay aligned automatically.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from pathlib import Path

from rich.table import Table

from evidence_collector.application.orchestrator import BundleBuildResult
from evidence_collector.application.strict_inputs import UnusedInputs
from evidence_collector.cli._logging import emit_event
from evidence_collector.cli._state import console, is_json_logs
from evidence_collector.cli._terminal import chosen_catalog
from evidence_collector.cli._text import escape
from evidence_collector.collectors.local import LocalCollectionError
from evidence_collector.controls.waivers import release_warnings
from evidence_collector.domain.models import CollectionError, EvidenceBundle, NormalizedEvidence
from evidence_collector.domain.text import fit
from evidence_collector.paths import relative_to_root


def render_summary(result: BundleBuildResult) -> None:
    """Render the release-readiness summary as a Rich table or NDJSON event."""
    summary = result.bundle.summary
    risk = summary.risk_assessment
    catalog = result.bundle.catalog

    if is_json_logs():
        emit_event(
            "bundle_built",
            bundle_id=result.bundle.bundle_id,
            release_status=summary.release_status.value,
            coverage=summary.evidence_coverage_score,
            confidence=summary.confidence_score,
            controls_met=summary.controls_met,
            controls_partial=summary.controls_partial,
            controls_missing=summary.controls_missing,
            controls_waived=summary.controls_waived,
            controls_not_applicable=summary.controls_not_applicable,
            evidence_count=len(result.bundle.evidence),
            collection_error_count=len(result.bundle.collection_errors),
            missing_critical_evidence=list(summary.missing_critical_evidence),
            risk_rationale=risk.rationale if risk else None,
            catalog=catalog.name if catalog else None,
            catalog_origin=catalog.origin if catalog else None,
            bundle_json=str(result.json_path) if result.json_path else None,
            report_md=str(result.markdown_path) if result.markdown_path else None,
            summary_html=str(result.html_path) if result.html_path else None,
        )
        return

    table = Table(title="Release readiness summary", show_header=False, box=None)
    table.add_row("Bundle ID", result.bundle.bundle_id)
    status = summary.release_status.value
    table.add_row("Release status", f"[verdict.{status}]{status}[/]")
    table.add_row(
        "Scores",
        f"coverage={summary.evidence_coverage_score} confidence={summary.confidence_score}",
    )
    table.add_row(
        "Controls",
        f"met={summary.controls_met} partial={summary.controls_partial} "
        f"missing={summary.controls_missing} waived={summary.controls_waived} "
        f"n/a={summary.controls_not_applicable}",
    )
    table.add_row(
        "Evidence count",
        str(len(result.bundle.evidence)),
    )
    chosen = chosen_catalog(result.bundle)
    if chosen:
        table.add_row("Catalog", chosen)
    if summary.missing_critical_evidence:
        table.add_row(
            "Missing critical/high",
            escape(", ".join(summary.missing_critical_evidence)),
        )
    if risk:
        table.add_row(
            "Risk-weighted",
            # No arrow to the final status: evidence anchored to another
            # commit can lower it too, and the rationale says which applied.
            escape(
                f"{risk.mode}: presence-based verdict {risk.base_release_status.value}. "
                f"{risk.rationale}"
            ),
        )
    console.print(table)
    if result.json_path:
        console.print(f"[output]bundle.json[/output]  → {escape(str(result.json_path))}")
    if result.markdown_path:
        console.print(f"[output]report.md[/output]    → {escape(str(result.markdown_path))}")
    if result.html_path:
        console.print(f"[output]summary.html[/output] → {escape(str(result.html_path))}")


def render_unused_inputs(inputs: UnusedInputs) -> None:
    """Report every input that is not evidence for the release."""
    _render_collection_errors(inputs.errors)
    _render_ignored_files(inputs.ignored)
    _render_other_commits(inputs.other_commit)


def _render_collection_errors(errors: Sequence[CollectionError | LocalCollectionError]) -> None:
    if not errors:
        return
    if is_json_logs():
        for error in errors:
            emit_event("collection_error", path=str(error.path), reason=error.reason)
        return
    console.print("[status.warn]Collection warnings:[/status.warn]")
    for error in errors:
        # The reason quotes the input file (a scanner name, a parser message);
        # unescaped, `[/x]` in it raised MarkupError and `[tag]` vanished.
        console.print(f"  - {escape(str(error.path))}: {escape(error.reason)}", soft_wrap=True)


_LISTED = 10


def _print_items(items: list[str]) -> None:
    for item in items[:_LISTED]:
        console.print(f"  - {escape(item)}", soft_wrap=True)
    if len(items) > _LISTED:
        console.print(f"  ... and {len(items) - _LISTED} more", soft_wrap=True)


def render_waiver_warnings(bundle: EvidenceBundle) -> None:
    """Say which waivers cover more than this release, or name no control of the catalog."""
    found = release_warnings(bundle)
    if not found:
        return
    if is_json_logs():
        for exc, warnings in found:
            emit_event(
                "waiver_warning",
                exception_id=exc.exception_id,
                control_id=exc.control_id,
                warnings=warnings,
            )
        return
    console.print("[status.warn]Waivers to check:[/status.warn]")
    _print_items([f"{e.exception_id} ({e.control_id}): {', '.join(w)}" for e, w in found])


def render_artifact_check(evidence_count: int, mismatch_count: int, not_checked: list[str]) -> None:
    """Say how much of the evidence `--verify-artifacts` could compare with a file.

    The files that differ are collection errors, listed with the others.
    """
    if is_json_logs():
        emit_event(
            "artifacts_checked",
            evidence_count=evidence_count,
            mismatch_count=mismatch_count,
            not_checked=not_checked,
        )
        return
    checked = evidence_count - len(not_checked)
    console.print(
        f"Evidence records compared with their artifact: {checked} of {evidence_count}. "
        f"Files that do not match: {mismatch_count}.",
        soft_wrap=True,
    )
    if not_checked:
        console.print(
            "[status.warn]No file or no SHA-256 to compare in:[/status.warn]", soft_wrap=True
        )
        _print_items(not_checked)


def _render_ignored_files(paths: Sequence[Path]) -> None:
    """Say which files no parser claimed.

    They are not collection errors and never reach the bundle; this only tells
    the user that the file they put there did not become evidence.
    """
    if not paths:
        return
    if is_json_logs():
        for path in paths:
            emit_event("artifact_ignored", path=str(path))
        return
    count = len(paths)
    noun, verb = ("file", "was") if count == 1 else ("files", "were")
    console.print(
        f"[status.warn]{count} {noun} matched no parser and {verb} not collected:[/status.warn]",
        soft_wrap=True,
    )
    _print_items([str(path) for path in paths])


def _render_other_commits(records: Sequence[NormalizedEvidence]) -> None:
    """Say which files were made for another commit, once per file."""
    if not records:
        return
    release = records[0].commit_sha
    files: dict[str, list[str]] = {}
    for record in records:
        if record.raw and record.raw.artifact_path:
            # A merged SARIF file gives one record per run, each with its commits.
            commits = files.setdefault(record.raw.artifact_path, [])
            declared = map(str, record.metadata.get("declared_commits") or [])
            commits.extend(commit for commit in declared if commit not in commits)
    if is_json_logs():
        for path, commits in files.items():
            emit_event(
                "evidence_commit_mismatch",
                path=path,
                declared_commits=commits,
                release_commit=release,
            )
        return
    console.print(
        f"[status.warn]Made for another commit than the release ({release}):[/status.warn]",
        soft_wrap=True,
    )
    for path, commits in files.items():
        made_for = fit(", ".join(commits), 200) or "commit not stated"
        console.print(f"  - {escape(path)}: {escape(made_for)}", soft_wrap=True)


def warn_absolute_paths(
    evidence: Iterable[NormalizedEvidence],
    errors: Iterable[CollectionError | LocalCollectionError],
    root: Path | None,
) -> None:
    """Say that the output records full local paths, and which flag avoids it.

    With a root given, `warn_outside_artifact_root` names what it does not cover.
    """
    if root is not None:
        return
    recorded = {Path(error.path) for error in errors}
    recorded.update(Path(e.raw.artifact_path) for e in evidence if e.raw and e.raw.artifact_path)
    absolute = sorted(path.as_posix() for path in recorded if path.is_absolute())
    if not absolute:
        return
    if is_json_logs():
        emit_event("absolute_path_recorded", count=len(absolute), example=absolute[0])
        return
    noun = "path is" if len(absolute) == 1 else "paths are"
    console.print(
        f"[status.warn]{len(absolute)} {noun} recorded in full, for example "
        f"{escape(absolute[0])}. Pass --artifact-root (the repository root, for example) to "
        "record them relative to it.[/status.warn]",
        soft_wrap=True,
    )


def warn_outside_artifact_root(directories: list[Path], root: Path | None) -> None:
    """Say when `--artifact-root` does not contain an input directory.

    Paths outside the root are recorded unchanged, so a mistyped root left
    every absolute local path in the bundle while the operator believed the
    flag had stripped them. Not an error: an input outside the root is
    sometimes deliberate.
    """
    if root is None:
        return
    outside = [
        d for d in directories if d.exists() and relative_to_root(d, root) == d and d.is_absolute()
    ]
    if root.exists() and not outside:
        return
    if is_json_logs():
        emit_event(
            "artifact_root_mismatch",
            artifact_root=str(root),
            root_exists=root.exists(),
            outside=[str(d) for d in outside],
        )
        return
    if not root.exists():
        console.print(
            f"[status.warn]--artifact-root {escape(str(root))} does not exist.[/status.warn]",
            soft_wrap=True,
        )
    for directory in outside:
        console.print(
            f"[status.warn]--artifact-root {escape(str(root))} does not contain "
            f"{escape(str(directory))}; its paths are recorded as given.[/status.warn]",
            soft_wrap=True,
        )
