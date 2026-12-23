"""Compare the artifacts on disk with the hashes that the evidence has for them."""

from __future__ import annotations

import hashlib
import os
from collections.abc import Iterable
from pathlib import Path

from evidence_collector.domain.models import CollectionError, NormalizedEvidence

_SHA256 = "sha256:"

# How each reason starts. A bundle has these errors in one list with the ones of
# the collectors, and only these lower the verdict.
_OUTSIDE = "the path is outside the directory"
_ABSENT = "the file the evidence was collected from is not there"
_UNREADABLE = "the file could not be read to compare it with the evidence"
_CHANGED = "the file is not the one the evidence was collected from: its SHA-256 differs"


def is_artifact_error(error: CollectionError) -> bool:
    """Whether ``check_artifacts`` wrote ``error``, which keeps a release from ``ready``."""
    return error.reason.startswith((_OUTSIDE, _ABSENT, _UNREADABLE, _CHANGED))


def is_changed(error: CollectionError) -> bool:
    """Whether ``error`` is about a file that was read and is another one."""
    return error.reason == _CHANGED


def check_artifacts(
    evidence: Iterable[NormalizedEvidence], root: Path
) -> tuple[list[CollectionError], list[str]]:
    """Return the artifacts that are not the ones collected, and what has no answer.

    The first list has one error per file. The second has the ids of the
    records that name no file or have no SHA-256. A record is only as good as
    the evidence file it came in: one edited there still matches its artifact.
    """
    recorded: dict[str, set[str]] = {}
    not_checked: list[str] = []
    for record in evidence:
        raw = record.raw
        digest = (raw.integrity_hash or "").lower() if raw else ""
        if raw and raw.artifact_path and digest.startswith(_SHA256):
            recorded.setdefault(raw.artifact_path, set()).add(digest)
        else:
            not_checked.append(record.evidence_id)
    errors = [
        CollectionError.clipped(path, reason)
        for path, digests in recorded.items()
        if (reason := _difference(path, digests, os.path.abspath(root)))
    ]
    return errors, not_checked


def _difference(recorded_path: str, digests: set[str], root: str) -> str | None:
    """Say why the file at ``recorded_path`` is not the one collected, or None if it is.

    The evidence can come from another job, so its paths are compared with
    ``root`` as text, before anything on disk or on the network is touched. A
    link below ``root`` is followed, because `collect` reads through it too.
    """
    path = Path(os.path.abspath(os.path.join(root, recorded_path)))
    if not path.is_relative_to(root):
        return (
            f"{_OUTSIDE} of the artifacts (--artifact-root), so the "
            "file was not compared with the evidence"
        )
    try:
        if not path.is_file():
            return _ABSENT
        with path.open("rb") as handle:
            actual = _SHA256 + hashlib.file_digest(handle, "sha256").hexdigest()
    except OSError as exc:
        return f"{_UNREADABLE}: {exc.strerror}"
    if digests != {actual}:
        return _CHANGED
    return None
