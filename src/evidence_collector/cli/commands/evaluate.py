"""``sdlc-evidence evaluate`` — turn an evidence list into a bundle."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Annotated

import typer

from evidence_collector.application.artifact_check import check_artifacts
from evidence_collector.application.bundle_file import quote_keys, read_json
from evidence_collector.application.orchestrator import BundleBuildResult, build_bundle
from evidence_collector.application.strict_inputs import UnusedInputs, made_for_another_commit
from evidence_collector.cli._builders import CommitShaOption, build_application, build_release
from evidence_collector.cli._errors import report_error
from evidence_collector.cli._exit_codes import (
    EXIT_INPUT_ERROR,
    UNREADABLE_INPUT,
    fail_on_exit_code,
    validate_fail_on,
)
from evidence_collector.cli._render import (
    render_artifact_check,
    render_summary,
    render_unused_inputs,
    render_waiver_warnings,
    warn_absolute_paths,
    warn_outside_artifact_root,
)
from evidence_collector.cli._state import EVIDENCE_ADAPTER
from evidence_collector.cli._strict import StrictInputs, stop_on_unused_inputs
from evidence_collector.collectors.local import LocalArtifactCollector, deduplicate_evidence
from evidence_collector.domain.models import CollectionError, NormalizedEvidence
from evidence_collector.exporters import ensure_directory, export_report_set
from evidence_collector.scoring import (
    DEFAULT_EPSS_PERCENTILE_THRESHOLD,
    RiskMode,
    RiskThresholds,
)

logger = logging.getLogger(__name__)


def _read_evidence_file(
    path: Path,
) -> tuple[list[NormalizedEvidence], list[CollectionError], list[Path]]:
    """Return what `collect` wrote to ``path``: evidence, collection errors, ignored files.

    `collect` writes an object with the three. A bare list is what earlier
    versions wrote and is still accepted, but it can say nothing about failed
    inputs, so a bundle built from one must not claim there were none.
    """
    if path.is_dir():
        raise IsADirectoryError(
            "it is a directory; pass the JSON file that `collect --output` wrote"
        )
    data = read_json(path)
    if not isinstance(data, dict):
        return EVIDENCE_ADAPTER.validate_python(data), [], []
    # Defaulting a missing key to an empty list turned `{}` or a typo into a
    # release verdict built from no evidence at all.
    if "evidence" not in data:
        raise ValueError(
            "the object has no `evidence` key; `collect --output` writes one, "
            "and a bare JSON list is also accepted"
        )
    unknown = data.keys() - {"evidence", "collection_errors", "ignored_files"}
    if unknown:
        logger.warning(
            "%s: ignored the top-level key(s) %s. Only `evidence`, `collection_errors` and "
            "`ignored_files` are read.",
            path,
            quote_keys(unknown),
        )
    try:
        raw_errors = list(data.get("collection_errors", []))
    except TypeError:
        raise ValueError("`collection_errors` must be a list") from None
    ignored = data.get("ignored_files", [])
    if not isinstance(ignored, list) or not all(isinstance(file, str) for file in ignored):
        raise ValueError("`ignored_files` must be a list of paths")
    return (
        EVIDENCE_ADAPTER.validate_python(data["evidence"]),
        [CollectionError.model_validate(entry) for entry in raw_errors],
        [Path(file) for file in ignored],
    )


def evaluate(
    evidence_paths: list[Path],
    application: str,
    repository: str,
    release_id: str,
    commit_sha: str,
    output_dir: Path,
    branch: str,
    environment: str,
    owner_team: str | None,
    catalog_path: str | None,
    fail_on: str,
    exceptions_dir: list[Path] | None = None,
    artifact_root: Path | None = None,
    risk_mode: str = "off",
    epss_percentile_threshold: float = DEFAULT_EPSS_PERCENTILE_THRESHOLD,
    strict_inputs: bool = False,
    verify_artifacts: bool = False,
) -> None:
    """Reusable core for ``evaluate`` and the legacy ``bundle`` alias.

    `--exceptions-dir` exists here because this is where controls are
    evaluated, and it existed only on `run`. The documented `collect` →
    `evaluate` split therefore could not apply a waiver at all: a control that
    `run` reports as WAIVED came out MISSING through the two-step flow, so the
    same evidence and the same approved, in-force exception produced two
    different release verdicts depending on which documented path was used.

    `--artifact-root` came with it: the waiver files are read here, so an
    unreadable one is recorded here, and without a root its absolute local
    path went into `collection_errors` of the published bundle.

    `--risk-mode` exists here for the same reason: `run` had it and the
    two-step flow did not, so evidence already carrying EPSS / KEV
    intelligence could not be weighed through `collect` and `evaluate`.
    """
    fail_on = validate_fail_on(fail_on)
    if risk_mode not in {mode.value for mode in RiskMode}:
        raise typer.BadParameter(
            f"--risk-mode must be 'off' or 'epss-weighted'; got '{risk_mode}'."
        )
    evidence: list[NormalizedEvidence] = []
    collection_errors: list[CollectionError] = []
    ignored: list[Path] = []
    for evidence_path in evidence_paths:
        try:
            records, errors, skipped = _read_evidence_file(evidence_path)
            # The same artifact can come twice, in one file or from two CI
            # jobs. `run` keeps one record; so does this.
            evidence, collisions = deduplicate_evidence([*evidence, *records])
            if collisions:
                raise ValueError("; ".join(collision.reason for collision in collisions))
        except UNREADABLE_INPUT as exc:
            report_error(
                f"Invalid evidence file {evidence_path}",
                exc,
                event="evaluate_failed",
                evidence=str(evidence_path),
                error_type=type(exc).__name__,
            )
            raise typer.Exit(code=EXIT_INPUT_ERROR) from exc
        collection_errors += [error for error in errors if error not in collection_errors]
        ignored += [file for file in skipped if file not in ignored]

    app_ = build_application(application, repository, environment, owner_team)
    release = build_release(release_id, commit_sha, branch)

    exceptions = []
    waiver_errors: list[CollectionError] = []
    waiver_files: list[Path] = []
    if exceptions_dir:
        # Reuse the collector rather than parsing waiver files here: it already
        # de-duplicates a waiver supplied through two directories, records an
        # unreadable one as a collection error instead of crashing, and strips
        # paths. Only the exceptions directories are handed to it.
        warn_outside_artifact_root(list(exceptions_dir), artifact_root)
        waiver_report = LocalArtifactCollector(
            release=release, exceptions_dirs=list(exceptions_dir), artifact_root=artifact_root
        ).collect()
        exceptions = waiver_report.exceptions
        waiver_files = waiver_report.sources
        waiver_errors = [
            CollectionError.clipped(error.path.as_posix(), error.reason)
            for error in waiver_report.errors
        ]
        ignored += waiver_report.ignored

    artifact_errors, not_checked = (
        check_artifacts(evidence, artifact_root or Path()) if verify_artifacts else ([], [])
    )

    bundle, _ = build_bundle(
        app_,
        release,
        evidence,
        catalog_path=catalog_path,
        exceptions=exceptions,
        risk_mode=RiskMode(risk_mode),
        risk_thresholds=RiskThresholds(epss_percentile_threshold=epss_percentile_threshold),
        collection_errors=[*collection_errors, *waiver_errors],
        artifact_errors=artifact_errors,
    )
    unused = UnusedInputs(
        errors=bundle.collection_errors,
        ignored=ignored,
        other_commit=made_for_another_commit(bundle.evidence),
    )
    if strict_inputs and unused:
        stop_on_unused_inputs(unused, event="evaluate_failed", output="bundle")

    ensure_directory(output_dir)
    reports = export_report_set(bundle, output_dir, inputs=waiver_files)

    result = BundleBuildResult(
        bundle=bundle,
        json_path=reports.json_path,
        markdown_path=reports.markdown_path,
        html_path=reports.html_path,
        unused_inputs=unused,
    )
    render_summary(result)
    render_unused_inputs(unused)
    # `collect` recorded the evidence paths, and warned about them itself.
    warn_absolute_paths([], waiver_errors, artifact_root)
    render_waiver_warnings(result.bundle)
    if verify_artifacts:
        render_artifact_check(len(evidence), len(artifact_errors), not_checked)
    raise typer.Exit(code=fail_on_exit_code(bundle.summary.release_status, fail_on))


def register(app: typer.Typer) -> None:
    """Attach the ``evaluate`` command to ``app``."""

    @app.command("evaluate")
    def cmd_evaluate(
        evidence_paths: Annotated[
            list[Path],
            typer.Option(
                "--evidence",
                help="Evidence file written by collect (can be given multiple times; the "
                "records are merged)",
            ),
        ],
        application: Annotated[str, typer.Option(help="Application name")],
        repository: Annotated[str, typer.Option(help="Repository reference")],
        release_id: Annotated[str, typer.Option("--release-id", help="Release identifier")],
        commit_sha: CommitShaOption,
        output_dir: Annotated[
            Path, typer.Option("--output-dir", help="Directory where bundle outputs are written")
        ] = Path("output"),
        branch: Annotated[str, typer.Option(help="Branch name")] = "main",
        environment: Annotated[
            str, typer.Option(help="Target environment recorded in the bundle as stated fact")
        ] = "production",
        owner_team: Annotated[
            str | None, typer.Option(help="Owning team recorded on the release context")
        ] = None,
        catalog_path: Annotated[
            # str, not Path: Path drops a leading ./, which the bundled-catalog
            # fallback needs to tell an explicit local path from a bare name.
            str | None,
            typer.Option(
                "--catalog", help="Control catalog: a path, or the bare name of a bundled catalog"
            ),
        ] = None,
        fail_on: Annotated[
            str,
            typer.Option(
                "--fail-on",
                help=(
                    "Verdict from which the exit code is non-zero: not_ready (default; a "
                    "conditional release exits 0) or conditional (it exits 1). 'ready' is "
                    "accepted and behaves like conditional. A ready release always exits 0, "
                    "a not_ready one always exits 2."
                ),
            ),
        ] = "not_ready",
        exceptions_dir: Annotated[
            list[Path] | None,
            typer.Option(
                "--exceptions-dir",
                help=(
                    "Directory with approved exception (waiver) files (can be given multiple times)"
                ),
            ),
        ] = None,
        artifact_root: Annotated[
            Path | None,
            typer.Option(
                "--artifact-root",
                help=(
                    "Base directory that absolute exception-file paths are rewritten "
                    "against, so collection errors record repo-relative paths instead "
                    "of local filesystem locations. --verify-artifacts looks for the "
                    "artifacts in it."
                ),
            ),
        ] = None,
        risk_mode: Annotated[
            str,
            typer.Option(
                "--risk-mode",
                help=(
                    "Verdict mode: 'off' (default; presence-based) or "
                    "'epss-weighted' (re-derive release_status from EPSS + KEV "
                    "data already on the evidence). Off preserves byte-stability."
                ),
            ),
        ] = "off",
        epss_percentile_threshold: Annotated[
            float,
            typer.Option(
                "--epss-percentile-threshold",
                help=(
                    "Under --risk-mode epss-weighted, a CVE with EPSS percentile "
                    ">= this value is treated as exploitable. Default 0.70."
                ),
                min=0.0,
                max=1.0,
            ),
        ] = DEFAULT_EPSS_PERCENTILE_THRESHOLD,
        strict_inputs: StrictInputs = False,
        verify_artifacts: Annotated[
            bool,
            typer.Option(
                "--verify-artifacts",
                help=(
                    "Compare each artifact with the SHA-256 that the evidence has for it. "
                    "A missing or changed file is recorded as a collection error and "
                    "keeps the release from ready. Files are looked for in "
                    "--artifact-root, or in the current directory."
                ),
            ),
        ] = False,
    ) -> None:
        """Evaluate an existing evidence list and produce the full bundle outputs."""
        evaluate(
            evidence_paths=evidence_paths,
            application=application,
            repository=repository,
            release_id=release_id,
            commit_sha=commit_sha,
            output_dir=output_dir,
            branch=branch,
            environment=environment,
            owner_team=owner_team,
            catalog_path=catalog_path,
            fail_on=fail_on,
            exceptions_dir=exceptions_dir,
            artifact_root=artifact_root,
            risk_mode=risk_mode,
            epss_percentile_threshold=epss_percentile_threshold,
            strict_inputs=strict_inputs,
            verify_artifacts=verify_artifacts,
        )
