"""One archive with a bundle, its reports and the files the evidence came from.

The archive is a plain tar with fixed owners, modes and times, so the same files
give the same bytes on every machine. Any tool can extract it, and ``sha256sum -c``
and ``verify`` check what comes out.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import tarfile
from collections.abc import Buffer, Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, BinaryIO

from evidence_collector.application.artifact_check import is_artifact_error, recorded_digests
from evidence_collector.application.bundle_file import BundleFile
from evidence_collector.application.secret_exposure import reason_to_leave_out
from evidence_collector.domain.models import NormalizedEvidence
from evidence_collector.exporters._atomic import write_atomic
from evidence_collector.parsers._common import read_artifact

_FOLDER = "release-evidence"
_FORMAT = "sdlc-evidence-pack/1"
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
# The most that the time field of a tar header holds, in the year 2242.
_LAST_SECOND = 8**11 - 1
# sha256sum escapes a backslash and a line break, and a backslash is part of a
# name on Linux and separates folders on Windows.
_NOT_IN_A_NAME = re.compile(r"[\\\x00-\x1f\x7f-\x9f\u2028\u2029]")


def can_be_packed(recorded_path: str) -> bool:
    """Whether a file extracted from an archive can have this path, below its folder."""
    path = PureWindowsPath(recorded_path)
    refused = path.anchor or ".." in path.parts or _NOT_IN_A_NAME.search(recorded_path)
    return not refused and PurePosixPath(recorded_path).as_posix() == recorded_path


@dataclass(frozen=True)
class Release:
    """A bundle and its reports, as they were read and checked, and where the raw files are.

    ``raw_files`` has the records of each file, by its path below ``artifact_root``.
    """

    bundle_path: Path
    source: BundleFile
    reports: Mapping[str, bytes]
    artifact_root: Path
    raw_files: Mapping[str, Sequence[NormalizedEvidence]]


@dataclass(frozen=True)
class Pack:
    """The archive that was written. ``notes`` has what pack.json says about single files."""

    sha256: str
    files: int
    raw_files: int
    notes: Mapping[str, list[dict[str, Any]]]


def write_pack(output: Path, release: Release, include: Collection[str] = ()) -> Pack:
    """Write the archive, or leave ``output`` as it was.

    A raw file that can quote a secret goes in only when ``include`` has its path.
    """
    bundle = release.source.bundle
    # A file that has records and an error of the collector is one that it read in part.
    read_in_part = {
        error.path for error in bundle.collection_errors if not is_artifact_error(error)
    }
    root = os.path.abspath(release.artifact_root)
    raw_paths = {recorded: Path(root, recorded) for recorded in release.raw_files}
    reports = [release.bundle_path.with_name(name) for name in release.reports]
    notes: dict[str, list[dict[str, Any]]] = {"left_out": []}
    digest = hashlib.sha256()

    def write(stream: BinaryIO) -> None:
        hashed = _HashedStream(stream, digest)
        with tarfile.open(fileobj=hashed, mode="w|", format=tarfile.PAX_FORMAT) as tar:
            archive = _Archive(tar, bundle.generated_at)
            for name, content in {"bundle.json": release.source.content, **release.reports}.items():
                archive.add(name, content)
            for recorded, path in raw_paths.items():
                records = release.raw_files[recorded]
                content = _read_collected(path, records)
                reason = reason_to_leave_out(
                    records, content, path, read_in_part=recorded in read_in_part
                )
                if reason and recorded not in include:
                    size, sha256 = len(content), _sha256(content)
                    notes["left_out"].append(
                        {"path": recorded, "sha256": sha256, "size": size, "reason": reason}
                    )
                    continue
                if reason:
                    notes.setdefault("included", []).append({"path": recorded, "reason": reason})
                archive.add(f"raw/{recorded}", content)
            manifest = {"format": _FORMAT, "bundle_sha256": release.source.sha256, **notes}
            text = json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
            archive.add("pack.json", text.encode("utf-8"))
            archive.add("SHA256SUMS", archive.checksums.encode("utf-8"))

    write_atomic(output, write, inputs=[release.bundle_path, *reports, *raw_paths.values()])

    raw_files = len(raw_paths) - len(notes["left_out"])
    return Pack(digest.hexdigest(), 1 + len(reports) + raw_files, raw_files, notes)


class _HashedStream(io.BufferedIOBase):
    """Writes to ``stream``, and adds the same bytes to ``digest``."""

    def __init__(self, stream: BinaryIO, digest: hashlib._Hash) -> None:
        self._stream = stream
        self._digest = digest

    def write(self, data: Buffer) -> int:
        self._digest.update(data)
        return self._stream.write(data)


class _Archive:
    """A tar whose files all have the time of the bundle, and the list of their digests."""

    def __init__(self, tar: tarfile.TarFile, generated_at: datetime) -> None:
        moment = generated_at if generated_at.tzinfo else generated_at.replace(tzinfo=UTC)
        self._tar = tar
        self._mtime = min(max((moment - _EPOCH) // timedelta(seconds=1), 0), _LAST_SECOND)
        self.checksums = ""

    def add(self, name: str, content: bytes) -> None:
        member = tarfile.TarInfo(f"{_FOLDER}/{name}")
        member.size, member.mtime = len(content), self._mtime
        self._tar.addfile(member, io.BytesIO(content))
        self.checksums += f"{_sha256(content)}  {name}\n"


def _sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def _read_collected(path: Path, records: Sequence[NormalizedEvidence]) -> bytes:
    artifact, content = read_artifact(path, "application/octet-stream")
    if recorded_digests(records) != {artifact.integrity_hash}:
        raise OSError(f"{path} changed while the pack was written")
    return content
