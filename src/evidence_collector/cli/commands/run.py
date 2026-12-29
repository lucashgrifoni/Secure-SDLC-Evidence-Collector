"""``sdlc-evidence run`` — full pipeline: collect, evaluate, export."""

from __future__ import annotations

from pathlib import Path, PureWindowsPath
from typing import Annotated, Literal, cast

import typer

from evidence_collector.application.orchestrator import BundleBuildResult, run_pipeline
from evidence_collector.application.profiles import ReleaseProfile, load_cra_context
from evidence_collector.application.strict_inputs import UnusedInputsError
from evidence_collector.cli._builders import CommitShaOption, build_application, build_release
from evidence_collector.cli._errors import report_error
from evidence_collector.cli._exit_codes import (
    EXIT_INPUT_ERROR,
    fail_on_exit_code,
    validate_fail_on,
)
from evidence_collector.cli._render import (
    render_summary,
    render_unused_inputs,
    render_waiver_warnings,
    warn_absolute_paths,
    warn_outside_artifact_root,
)
from evidence_collector.cli._run_view import render_run_view
from evidence_collector.cli._state import console
from evidence_collector.cli._strict import StrictInputs, stop_on_unused_inputs
from evidence_collector.cli._terminal import uses_layout
from evidence_collector.collectors.github import GitHubCollector, GitHubCollectorConfig
from evidence_collector.domain.models import NormalizedEvidence
from evidence_collector.paths import relative_to_root
from evidence_collector.scoring import (
    DEFAULT_EPSS_PERCENTILE_THRESHOLD,
    RiskMode,
    RiskThresholds,
)


def register(app: typer.Typer) -> None:
    """Attach the ``run`` command to ``app``."""

    @app.command("run")
    def cmd_run(
        application: Annotated[str, typer.Option(help="Application name")],
        repository: Annotated[str, typer.Option(help="Repository reference, e.g. owner/repo")],
        release_id: Annotated[str, typer.Option("--release-id", help="Release identifier")],
        commit_sha: CommitShaOption,
        output_dir: Annotated[
            Path,
            typer.Option("--output-dir", help="Directory where bundle outputs are written"),
        ] = Path("output"),
        branch: Annotated[str, typer.Option(help="Branch name")] = "main",
        environment: Annotated[str, typer.Option(help="Target environment")] = "production",
        owner_team: Annotated[str | None, typer.Option(help="Owner team")] = None,
        pipeline_run_id: Annotated[
            str | None,
            typer.Option(
                "--pipeline-run-id",
                help="CI pipeline run identifier recorded on the release context",
            ),
        ] = None,
        build_id: Annotated[
            str | None,
            typer.Option("--build-id", help="Build identifier recorded on the release context"),
        ] = None,
        artifact_digest: Annotated[
            str | None,
            typer.Option(
                "--artifact-digest",
                help="Digest of the artifact this release produces (e.g. sha256:...)",
            ),
        ] = None,
        tag: Annotated[
            str | None, typer.Option("--tag", help="Git tag for the release, when one exists")
        ] = None,
        artifacts_dir: Annotated[
            list[Path] | None,
            typer.Option(
                "--artifacts-dir",
                help="Directory with raw evidence artifacts (can be given multiple times)",
            ),
        ] = None,
        attestations_dir: Annotated[
            list[Path] | None,
            typer.Option(
                "--attestations-dir",
                help="Directory with YAML/JSON attestations (can be given multiple times)",
            ),
        ] = None,
        exceptions_dir: Annotated[
            list[Path] | None,
            typer.Option(
                "--exceptions-dir",
                help=(
                    "Directory with YAML/JSON exception (waiver) files"
                    " (can be given multiple times)"
                ),
            ),
        ] = None,
        catalog_path: Annotated[
            # str, not Path: Path drops a leading ./, which the bundled-catalog
            # fallback needs to tell an explicit local path from a bare name.
            str | None,
            typer.Option(
                "--catalog", help="Control catalog: a path, or the bare name of a bundled catalog"
            ),
        ] = None,
        pull_request: Annotated[
            str | None,
            typer.Option(
                "--pull-request",
                metavar="NUMBER|auto",
                help=(
                    "GitHub pull request to read the code review from: its number, or "
                    "'auto' for the one that was merged with --commit-sha"
                ),
            ),
        ] = None,
        workflow_run: Annotated[
            int | None,
            typer.Option("--workflow-run", help="GitHub Actions run ID to record"),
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
        artifact_root: Annotated[
            Path | None,
            typer.Option(
                "--artifact-root",
                help=(
                    "Base directory that absolute artifact paths are rewritten against. "
                    "Set this (e.g. to the repository root) so the bundle records "
                    "repo-relative paths instead of leaking local filesystem "
                    "locations."
                ),
            ),
        ] = None,
        risk_mode: Annotated[
            str,
            typer.Option(
                "--risk-mode",
                help=(
                    "Verdict mode: 'off' (default; presence-based) or "
                    "'epss-weighted' (weigh EPSS + KEV data on the evidence; "
                    "collection attaches none, so the mode is recorded here and "
                    "applied by a later 'enrich'). Off preserves byte-stability."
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
        profile: Annotated[
            str,
            typer.Option(
                "--profile",
                help=(
                    "Regulatory profile: 'none' (default), 'cra-2026' (EU CRA "
                    "reporting context), or 'fedramp-20x' (FedRAMP CR26 "
                    "reference metadata). Annotates evidence; does not change "
                    "the verdict."
                ),
            ),
        ] = "none",
        cra_context_path: Annotated[
            Path | None,
            typer.Option(
                "--cra-context",
                help="Release-bound CRA operator context JSON; requires --profile cra-2026",
            ),
        ] = None,
        fedramp_class: Annotated[
            str | None,
            typer.Option(
                "--fedramp-class",
                help=(
                    "Operator-selected CR26 class A, B, C or D (any case), recorded as "
                    "metadata only; requires --profile fedramp-20x"
                ),
            ),
        ] = None,
        strict_inputs: StrictInputs = False,
    ) -> None:
        """Run the full pipeline: collect, evaluate, and export the bundle."""
        fail_on = validate_fail_on(fail_on)
        if risk_mode not in {"off", "epss-weighted"}:
            raise typer.BadParameter(
                f"--risk-mode must be 'off' or 'epss-weighted'; got '{risk_mode}'."
            )
        if profile not in {p.value for p in ReleaseProfile}:
            raise typer.BadParameter(
                f"--profile must be one of {sorted(p.value for p in ReleaseProfile)}; "
                f"got '{profile}'."
            )
        pull_number = _pull_request_number(pull_request)
        app_ = build_application(application, repository, environment, owner_team)
        release = build_release(
            release_id, commit_sha, branch, pipeline_run_id, build_id, artifact_digest, tag
        )
        if cra_context_path is not None and profile != "cra-2026":
            raise typer.BadParameter("--cra-context requires --profile cra-2026")
        cra_context = load_cra_context(str(cra_context_path)) if cra_context_path else None
        if cra_context and (
            cra_context.release_id != release_id
            or cra_context.commit_sha.lower() != commit_sha.lower()
        ):
            raise typer.BadParameter("CRA context must match --release-id and --commit-sha")
        fedramp_class = fedramp_class.upper() if fedramp_class is not None else None
        if fedramp_class is not None and (
            profile != "fedramp-20x" or fedramp_class not in {"A", "B", "C", "D"}
        ):
            raise typer.BadParameter(
                "--fedramp-class requires --profile fedramp-20x and a class A, B, C or D"
            )

        # A missing directory is a collection error while anything else can be
        # read. When no source was given, or every directory passed is missing
        # and no other source was asked for, nothing can be collected at all:
        # exit 3 before any output.
        input_dirs = [*(artifacts_dir or []), *(attestations_dir or []), *(exceptions_dir or [])]
        if (
            pull_request is None
            and workflow_run is None
            and not any(Path(d).exists() for d in input_dirs)
        ):
            if input_dirs:
                # Same redaction as collection_errors: relative to --artifact-root.
                listed = ", ".join(
                    str(relative_to_root(Path(d), artifact_root)) for d in input_dirs
                )
                reason = f"none of the input directories exist ({listed})"
                # Read as a Windows path on every system, because Git Bash can hand
                # one to a Linux container. `/x` has an anchor in that reading too.
                if not all(PureWindowsPath(d).anchor for d in input_dirs):
                    reason += "; relative paths are read from the current directory"
            else:
                reason = (
                    "no evidence source was given (--artifacts-dir, --attestations-dir, "
                    "--exceptions-dir, --pull-request or --workflow-run)"
                )
            report_error(
                f"{reason}; nothing was collected and no bundle was written",
                event="run_failed",
            )
            raise typer.Exit(code=EXIT_INPUT_ERROR)

        extra_evidence: list[NormalizedEvidence] = []
        if pull_request is not None or workflow_run is not None:
            config = GitHubCollectorConfig.from_env(repository=repository)
            with GitHubCollector(config=config, release=release) as gh:
                if pull_request == "auto":
                    pull_number = gh.find_merged_pull_request()
                if pull_number is not None:
                    extra_evidence.append(gh.collect_pull_request(pull_number))
                if workflow_run is not None:
                    extra_evidence.append(gh.collect_workflow_run(workflow_run))

        warn_outside_artifact_root([Path(d) for d in input_dirs], artifact_root)
        try:
            result = run_pipeline(
                application=app_,
                release=release,
                artifacts_dirs=list(artifacts_dir) if artifacts_dir else [],
                attestations_dirs=list(attestations_dir) if attestations_dir else [],
                exceptions_dirs=list(exceptions_dir) if exceptions_dir else [],
                extra_evidence=extra_evidence,
                output_dir=output_dir,
                catalog_path=catalog_path,
                artifact_root=artifact_root,
                risk_mode=RiskMode(risk_mode),
                risk_thresholds=RiskThresholds(epss_percentile_threshold=epss_percentile_threshold),
                profile=ReleaseProfile(profile),
                cra_context=cra_context,
                fedramp_class=cast(Literal["A", "B", "C", "D"] | None, fedramp_class),
                strict_inputs=strict_inputs,
            )
        except UnusedInputsError as exc:
            stop_on_unused_inputs(exc.inputs, event="run_failed", output="bundle")
        exit_code = fail_on_exit_code(result.bundle.summary.release_status, fail_on)
        if uses_layout(console):
            # Warnings first, so the verdict block ends the output with the exit code.
            _render_warnings(result, artifact_root)
            render_run_view(console, result, exit_code)
        else:
            render_summary(result)
            _render_warnings(result, artifact_root)

        raise typer.Exit(code=exit_code)


def _pull_request_number(value: str | None) -> int | None:
    """Return the number in ``--pull-request``; with ``auto`` only GitHub knows it."""
    if value is None or value == "auto":
        return None
    try:
        return int(value)
    except ValueError:
        raise typer.BadParameter(
            f"--pull-request must be a number or 'auto'; got '{value}'."
        ) from None


def _render_warnings(result: BundleBuildResult, artifact_root: Path | None) -> None:
    render_unused_inputs(result.unused_inputs)
    warn_absolute_paths(result.bundle.evidence, result.bundle.collection_errors, artifact_root)
    render_waiver_warnings(result.bundle)
