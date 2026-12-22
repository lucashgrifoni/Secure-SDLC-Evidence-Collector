"""The rule behind ``--strict-inputs``: every input is evidence for the release.

A run reports the inputs it could not use and gives its verdict on the rest.
Strict mode refuses to give one instead, so a scanner that wrote a truncated
file, or a report in a format nobody reads, cannot pass for a complete set.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

from evidence_collector.collectors.local import LocalCollectionError
from evidence_collector.domain.models import CollectionError, NormalizedEvidence


def made_for_another_commit(evidence: Iterable[NormalizedEvidence]) -> list[NormalizedEvidence]:
    """The records whose file names a commit that is not the release commit.

    Evidence read from the GitHub API is left out: it has no file, and its
    status already says that it does not count.
    """
    return [
        record
        for record in evidence
        if record.metadata.get("release_commit_match") is False
        and record.raw is not None
        and record.raw.artifact_path is not None
    ]


@dataclass(frozen=True)
class UnusedInputs:
    """The inputs of a run that are not evidence for its release."""

    errors: Sequence[CollectionError | LocalCollectionError] = ()
    ignored: Sequence[Path] = ()
    other_commit: Sequence[NormalizedEvidence] = ()

    def __bool__(self) -> bool:
        return bool(self.errors or self.ignored or self.other_commit)

    def __str__(self) -> str:
        files = len({record.raw.artifact_path for record in self.other_commit if record.raw})
        counts = [
            (len(self.errors), "collection error", "collection errors"),
            (len(self.ignored), "file matched no parser", "files matched no parser"),
            (files, "file made for another commit", "files made for another commit"),
        ]
        return ", ".join(f"{n} {one if n == 1 else many}" for n, one, many in counts if n)


class UnusedInputsError(ValueError):
    """Strict mode found an input that is not evidence for the release."""

    def __init__(self, inputs: UnusedInputs) -> None:
        super().__init__(str(inputs))
        self.inputs = inputs
