"""The three files that together describe one release.

`bundle.json`, `report.md` and `summary.html` are not three independent
outputs — they are three renderings of the same verdict, and they are only
useful if they agree. Writing them one at a time meant they could disagree,
so a stale `report.md` next to a fresh `bundle.json` reads as the current
verdict. Each report names the digest of its bundle, and `check_reports`
compares the ones on disk with it.

Exporting them as a set makes that state unreachable in every failure this
tool can actually hit: rendering happens before any file is touched, and the
staged files all reach disk before any of them is put in place.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from evidence_collector import __version__
from evidence_collector.domain.models import EvidenceBundle
from evidence_collector.exporters._atomic import write_all_or_nothing
from evidence_collector.exporters.html import bundle_to_html
from evidence_collector.exporters.json_exporter import bundle_to_json
from evidence_collector.exporters.markdown import bundle_to_markdown

__all__ = [
    "REPORT_RENDERERS",
    "ReportCheck",
    "ReportSet",
    "ReportState",
    "check_report",
    "check_reports",
    "export_report_set",
    "read_reports",
]

REPORT_RENDERERS = {"report.md": bundle_to_markdown, "summary.html": bundle_to_html}

# Where each report names the version that wrote it. Text from the inputs cannot
# take these forms: both reports escape the characters around the version.
_VERSION = r"([0-9A-Za-z.+!-]{1,64})"
_VERSION_LINES = {
    "report.md": re.compile(rf"^\| Collector version \| `{_VERSION}` \|$", re.MULTILINE),
    "summary.html": re.compile(rf"<p>Produced by Secure SDLC Evidence Collector {_VERSION} "),
}


@dataclass(frozen=True)
class ReportSet:
    json_path: Path
    markdown_path: Path
    html_path: Path


class ReportState(StrEnum):
    """What the comparison of a report with its bundle showed."""

    MATCH = "match"
    MISMATCH = "mismatch"
    NOT_COMPARED = "not_compared"


@dataclass(frozen=True)
class ReportCheck:
    """One report next to a bundle. ``version`` is None when the report names none."""

    file: str
    state: ReportState
    version: str | None

    @property
    def reason(self) -> str:
        """Why the report is not a match, in the words that the commands print."""
        if self.state is ReportState.MISMATCH:
            return "this bundle does not render it"
        if self.version:
            return f"version {self.version} wrote it; run verify --reports with that version"
        return "it names no collector version, so 4.3 or older wrote it, or someone changed it"


def read_reports(folder: Path) -> dict[str, bytes]:
    """The reports that exist in ``folder``, by name."""
    return {
        name: (folder / name).read_bytes() for name in REPORT_RENDERERS if (folder / name).is_file()
    }


def check_reports(bundle: EvidenceBundle, folder: Path) -> list[ReportCheck]:
    """Compare the reports that exist in ``folder`` with the ones of ``bundle``."""
    return [check_report(bundle, *report) for report in read_reports(folder).items()]


def check_report(bundle: EvidenceBundle, name: str, content: bytes) -> ReportCheck:
    """Render the report ``name`` again, and compare it with ``content``.

    A report that names another version is rendered with that name. When it still
    differs, the cause can be that version, so the result is not a mismatch.
    """
    written = _with_one_line_ending(content.decode("utf-8", errors="replace"))
    named = _VERSION_LINES[name].search(written)
    if named is None:
        return ReportCheck(name, ReportState.NOT_COMPARED, None)
    version = named[1]
    if written == _with_one_line_ending(REPORT_RENDERERS[name](bundle, version)):
        return ReportCheck(name, ReportState.MATCH, version)
    state = ReportState.MISMATCH if version == __version__ else ReportState.NOT_COMPARED
    return ReportCheck(name, state, version)


def _with_one_line_ending(text: str) -> str:
    """A checkout or a copy can change the line endings of a text file."""
    return text.replace("\r\n", "\n").replace("\r", "\n")


def export_report_set(
    bundle: EvidenceBundle, output_dir: Path, *, inputs: Sequence[Path] = ()
) -> ReportSet:
    """Write the whole report set for `bundle`, or leave the directory alone.

    `inputs` are the files the bundle was made from. None of them is replaced.
    """
    output_dir = Path(output_dir).expanduser()
    paths = ReportSet(
        json_path=output_dir / "bundle.json",
        markdown_path=output_dir / "report.md",
        html_path=output_dir / "summary.html",
    )
    # Render first: a template error or an unserialisable value fails here,
    # while the previous run's output is still intact and still consistent.
    write_all_or_nothing(
        {
            paths.json_path: bundle_to_json(bundle) + "\n",
            paths.markdown_path: bundle_to_markdown(bundle),
            paths.html_path: bundle_to_html(bundle),
        },
        inputs=inputs,
    )
    return paths
