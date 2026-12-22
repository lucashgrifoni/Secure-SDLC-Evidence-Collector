"""``sdlc-evidence collect`` — walk local dirs and emit normalized evidence."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Annotated

import typer

from evidence_collector.cli._builders import CommitShaOption, build_release
from evidence_collector.cli._logging import emit_event
from evidence_collector.cli._render import render_ignored_artifacts, warn_outside_artifact_root
from evidence_collector.cli._state import EVIDENCE_ADAPTER, console, is_json_logs
from evidence_collector.cli._text import escape
from evidence_collector.domain.models import CollectionError
from evidence_collector.exporters._atomic import write_atomic


def register(app: typer.Typer) -> None:
    """Attach the ``collect`` command to ``app``."""

    @app.command("collect")
    def cmd_collect(
        release_id: Annotated[str, typer.Option("--release-id", help="Release identifier")],
        commit_sha: CommitShaOption,
        output_path: Annotated[
            Path, typer.Option("--output", help="Where to write the evidence file (JSON object)")
        ] = Path("evidence.json"),
        branch: Annotated[str, typer.Option(help="Branch name")] = "main",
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
        artifact_root: Annotated[
            Path | None,
            typer.Option(
                "--artifact-root",
                help=(
                    "Base directory that absolute artifact paths are rewritten against. "
                    "Set this (e.g. to the repository root) so the evidence records "
                    "repo-relative paths instead of leaking local filesystem "
                    "locations."
                ),
            ),
        ] = None,
    ) -> None:
        """Collect evidence from local directories and write the normalized list.

        Pass the result to `evaluate --evidence` to build the bundle.

        \f
        `--artifact-root` exists here as well as on `run` because this is where
        the paths are recorded. Without it the documented `collect` → `evaluate`
        split had no way to strip them at all: the flag was on `run` only, so
        the two-step flow — a first-class, documented alternative — always wrote
        absolute local paths into the evidence list and from there into the
        published bundle.
        """
        release = build_release(release_id, commit_sha, branch)
        from evidence_collector.collectors.local import LocalArtifactCollector

        warn_outside_artifact_root(
            [*(artifacts_dir or []), *(attestations_dir or [])], artifact_root
        )
        collector = LocalArtifactCollector(
            release=release,
            artifacts_dirs=list(artifacts_dir) if artifacts_dir else [],
            attestations_dirs=list(attestations_dir) if attestations_dir else [],
            artifact_root=artifact_root,
        )
        report = collector.collect()
        # Envelope, not a bare list. The bare list had nowhere to carry the
        # collection errors, so the documented `collect` -> `evaluate` split
        # dropped them at the boundary: the console warned, the file did not
        # record it, and the resulting bundle asserted `collection_errors: []`
        # — a positive claim that nothing had failed to parse.
        #
        # `evaluate` still accepts a bare list, so files written by earlier
        # versions keep working.
        payload = {
            "evidence": EVIDENCE_ADAPTER.dump_python(report.evidence, mode="json"),
            "collection_errors": [
                CollectionError.clipped(error.path.as_posix(), error.reason).model_dump()
                for error in report.errors
            ],
        }
        text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
        write_atomic(output_path, text, inputs=report.sources)
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        if is_json_logs():
            emit_event(
                "evidence_collected",
                evidence_count=len(report.evidence),
                output=str(output_path),
                sha256=digest,
            )
            for error in report.errors:
                emit_event("collection_error", path=str(error.path), reason=error.reason)
        else:
            console.print(
                f"[output]Collected[/output] {len(report.evidence)} evidence records → {escape(str(output_path))}"
            )
            console.print(f"SHA-256 of the evidence file: {digest}", soft_wrap=True)
            if report.errors:
                console.print("[status.warn]Collection warnings:[/status.warn]")
                for error in report.errors:
                    console.print(
                        f"  - {escape(str(error.path))}: {escape(error.reason)}", soft_wrap=True
                    )
        render_ignored_artifacts(report.ignored)
