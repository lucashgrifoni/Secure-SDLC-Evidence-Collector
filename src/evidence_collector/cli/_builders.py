"""Factories for the two domain inputs every command needs.

The CLI accepts free-form scalars and produces validated domain
objects. A value the domain rejects is reported by the option it came from.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Annotated

import typer
from pydantic import ValidationError
from pydantic_core import ErrorDetails

from evidence_collector.domain.models import Application, ReleaseContext

_COMMIT_SHA_FORMAT = "7 to 64 hexadecimal characters"

CommitShaOption = Annotated[
    str,
    typer.Option("--commit-sha", help=f"Commit SHA for the release, {_COMMIT_SHA_FORMAT}"),
]


def _rejection(error: ErrorDetails) -> str:
    """Describe a rejected field by the option it came from."""
    field = str(error["loc"][0])
    if field == "commit_sha":
        return f"--commit-sha must be {_COMMIT_SHA_FORMAT}; got {error['input']!r}"
    option = "application" if field == "name" else field.replace("_", "-")
    return f"--{option}: {error['msg']}"


@contextmanager
def _rejected_by_option() -> Iterator[None]:
    """Turn what a domain model rejects into a rejected command line."""
    try:
        yield
    except ValidationError as exc:
        reasons = [_rejection(error) for error in exc.errors(include_url=False)]
        raise typer.BadParameter("; ".join(reasons)) from exc


def build_application(
    name: str,
    repository: str,
    environment: str,
    owner_team: str | None,
) -> Application:
    """Build a validated :class:`Application` from CLI scalars."""
    with _rejected_by_option():
        return Application(
            name=name,
            repository=repository,
            environment=environment,
            owner_team=owner_team,
        )


def build_release(
    release_id: str,
    commit_sha: str,
    branch: str,
    pipeline_run_id: str | None = None,
    build_id: str | None = None,
    artifact_digest: str | None = None,
    tag: str | None = None,
) -> ReleaseContext:
    """Build a validated :class:`ReleaseContext` from CLI scalars."""
    with _rejected_by_option():
        return ReleaseContext(
            release_id=release_id,
            commit_sha=commit_sha,
            branch=branch,
            pipeline_run_id=pipeline_run_id,
            build_id=build_id,
            artifact_digest=artifact_digest,
            tag=tag,
        )
