"""Compare the artifacts on disk with the hashes that the evidence has for them."""

from __future__ import annotations

import hashlib
import os
from collections.abc import Iterable
from pathlib import Path

from evidence_collector.domain.models import CollectionError, NormalizedEvidence, RawEvidenceRef

_SHA256 = "sha256:"

# How each reason starts. A bundle has these errors in one list with the ones of
# the collectors, and only these lower the verdict.
_OUTSIDE = "the path is outside the directory"
_ABSENT = "the file the evidence was collected from is not there"
_UNREADABLE = "the file could not be read to compare it with the evidence"
_CHANGED = "the file is not the one the evidence was collected from: its SHA-256 differs"
_SHARED = (
    "the evidence has two different files with this path. Give each one a path of its own "
    "and collect them again"
)


def is_artifact_error(error: CollectionError) -> bool:
    """Whether ``check_artifacts`` wrote ``error``, which keeps a release from ``ready``."""
    return error.reason.startswith((_OUTSIDE, _ABSENT, _UNREADABLE, _CHANGED, _SHARED))


def is_mismatch(error: CollectionError) -> bool:
    """Whether ``error`` is about a file that was read and is not the one of the evidence."""
    return error.reason in (_CHANGED, _SHARED)


def check_artifacts(
    evidence: Iterable[NormalizedEvidence], root: Path
) -> tuple[list[CollectionError], list[str]]:
    """Return the artifacts that are not the ones collected, and what has no answer.

    The first list has one error per file. The second has the ids of the
    records that name no file or have no SHA-256. A record is only as good as
    the evidence file it came in: one edited there still matches its artifact.
    """
    recorded, not_checked = recorded_artifacts(evidence)
    errors = [
        CollectionError.clipped(path, reason)
        for path, records in recorded.items()
        if (reason := _difference(path, recorded_digests(records), os.path.abspath(root)))
    ]
    return errors, not_checked


def recorded_artifacts(
    evidence: Iterable[NormalizedEvidence],
) -> tuple[dict[str, list[NormalizedEvidence]], list[str]]:
    """Group the records by the path of their file, and list the ids that name none."""
    recorded: dict[str, list[NormalizedEvidence]] = {}
    not_checked: list[str] = []
    for record in evidence:
        raw = record.raw
        if raw and raw.artifact_path and _digest(raw).startswith(_SHA256):
            recorded.setdefault(raw.artifact_path, []).append(record)
        else:
            not_checked.append(record.evidence_id)
    return recorded, not_checked


def recorded_digests(records: Iterable[NormalizedEvidence]) -> set[str]:
    """The ``sha256:`` digests that the records of one file have for it."""
    return {_digest(record.raw) for record in records if record.raw}


def _digest(raw: RawEvidenceRef) -> str:
    return (raw.integrity_hash or "").lower()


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
    if len(digests) > 1:
        return _SHARED
    if digests != {actual}:
        return _CHANGED
    return None
