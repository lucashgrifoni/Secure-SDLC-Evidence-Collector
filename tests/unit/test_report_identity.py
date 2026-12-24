"""A file is evidence only when it is a report of the format that it is read as.

Formats are recognised by the keys of the JSON, and other tools use some of the same
names. Taken for the wrong format, a file with findings was a clean scan, or an SBOM.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from evidence_collector.collectors.local import LocalArtifactCollector, LocalCollectionReport
from evidence_collector.domain.enums import EvidenceType
from evidence_collector.domain.models import ReleaseContext


def _collect(
    folder: Path, release: ReleaseContext, report: dict[str, Any]
) -> LocalCollectionReport:
    (folder / "report.json").write_text(json.dumps(report), encoding="utf-8")
    return LocalArtifactCollector(release, artifacts_dirs=[folder]).collect()


@pytest.mark.parametrize(
    "report",
    [
        # `results`, as in OSV-Scanner.
        {"version": "1.140.0", "results": [{"check_id": "r", "path": "a.py"}], "errors": []},
        {"version": "1.140.0", "results": [], "errors": [], "paths": {"scanned": ["a.py"]}},
        {"results": [{"rule_id": "AVD-AWS-0107", "severity": "CRITICAL"}]},
        {"results": [1, "packages"]},
        # `components`, as in CycloneDX.
        {"openapi": "3.1.0", "info": {"title": "api"}, "components": {"schemas": {}}},
        {"total": 1, "issues": [{"severity": "CRITICAL"}], "components": [{"qualifier": "FIL"}]},
        {"components": [{"packageUrl": "pkg:npm/a@1"}], "matchSummary": {"totalComponentCount": 1}},
        {"specVersion": "1", "components": {"schemas": {}}},
        # `runs`, as in SARIF.
        {"cypressVersion": "13.5.0", "totalFailed": 1, "runs": [{"stats": {"failures": 1}}]},
    ],
    ids=[
        "semgrep",
        "clean semgrep",
        "tfsec",
        "results that are no objects",
        "OpenAPI",
        "SonarQube",
        "Nexus IQ",
        "components that are no list",
        "Cypress",
    ],
)
def test_a_json_file_of_another_tool_is_ignored(
    sample_release: ReleaseContext, tmp_path: Path, report: dict[str, Any]
) -> None:
    collected = _collect(tmp_path, sample_release, report)

    assert collected.evidence == []
    assert collected.errors == []
    assert [path.name for path in collected.ignored] == ["report.json"]


@pytest.mark.parametrize(
    ("report", "evidence_type"),
    [
        ({"specVersion": "1.5", "components": [{"name": "a"}]}, EvidenceType.SBOM),
        ({"spdxVersion": "SPDX-2.3", "packages": []}, EvidenceType.SBOM),
        ({"runs": [{"results": []}]}, EvidenceType.SAST_SCAN),
        ({"runs": [{"tool": {"driver": {"name": "Semgrep"}}}]}, EvidenceType.SAST_SCAN),
        ({"runs": [{}, {"results": []}]}, EvidenceType.SAST_SCAN),
    ],
    ids=[
        "CycloneDX without bomFormat",
        "SPDX 2",
        "SARIF without tool",
        "SARIF without results",
        "SARIF with an empty run",
    ],
)
def test_a_report_of_the_format_is_read_even_when_incomplete(
    sample_release: ReleaseContext,
    tmp_path: Path,
    report: dict[str, Any],
    evidence_type: EvidenceType,
) -> None:
    collected = _collect(tmp_path, sample_release, report)

    assert {evidence.evidence_type for evidence in collected.evidence} == {evidence_type}


@pytest.mark.parametrize("runs", [[], {}, None, 3, [""]])
def test_a_sarif_with_no_run_to_read_is_an_error_and_not_ignored(
    sample_release: ReleaseContext, tmp_path: Path, runs: object
) -> None:
    collected = _collect(tmp_path, sample_release, {"version": "2.1.0", "runs": runs})

    (error,) = collected.errors
    assert error.reason.startswith("SARIF file")
    assert collected.ignored == []
