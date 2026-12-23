"""``sdlc-evidence bundle`` — naming alias of ``evaluate`` kept for compat."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from evidence_collector.cli._builders import CommitShaOption
from evidence_collector.cli.commands.evaluate import evaluate


def register(app: typer.Typer) -> None:
    """Attach the ``bundle`` alias command to ``app``."""

    @app.command("bundle")
    def cmd_bundle(
        evidence_paths: Annotated[
            list[Path],
            typer.Option(
                "--evidence",
                help="Evidence file written by collect (can be given multiple times; the "
                "records are merged)",
            ),
        ],
        application: Annotated[str, typer.Option(help="Application name")],
        repository: Annotated[str, typer.Option(help="Repository reference, e.g. owner/repo")],
        release_id: Annotated[str, typer.Option("--release-id", help="Release identifier")],
        commit_sha: CommitShaOption,
        output_dir: Annotated[
            Path, typer.Option("--output-dir", help="Directory where bundle outputs are written")
        ] = Path("output"),
        branch: Annotated[str, typer.Option(help="Branch name")] = "main",
        environment: Annotated[
            str, typer.Option(help="Target environment recorded in the bundle as stated fact")
        ] = "production",
        catalog_path: Annotated[
            # str, not Path: Path drops a leading ./, which the bundled-catalog
            # fallback needs to tell an explicit local path from a bare name.
            str | None,
            typer.Option(
                "--catalog", help="Control catalog: a path, or the bare name of a bundled catalog"
            ),
        ] = None,
    ) -> None:
        """Partial alias of `evaluate`: no waivers, owner team, risk mode or --fail-on.

        It always gates at --fail-on not_ready and does not accept --owner-team,
        --exceptions-dir, --artifact-root, --risk-mode, --epss-percentile-threshold,
        --strict-inputs or --verify-artifacts. Use `evaluate` when you need any of them.
        """
        evaluate(
            evidence_paths=evidence_paths,
            application=application,
            repository=repository,
            release_id=release_id,
            commit_sha=commit_sha,
            output_dir=output_dir,
            branch=branch,
            environment=environment,
            owner_team=None,
            catalog_path=catalog_path,
            fail_on="not_ready",
        )
