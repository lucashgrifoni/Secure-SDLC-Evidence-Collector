"""One text that is not plain Unicode does not end the run or lose the evidence."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from tests.conftest import Cli

_SAMPLE = Path("examples/sample_release").resolve()
_RELEASE = ["--release-id", "2026.04.10", "--commit-sha", "abcdef1234567890"]
_IDENTITY = ["--application", "payments-api", "--repository", "acme/payments-api", *_RELEASE]
# Linux stores a file name as bytes, and Python shows a byte that is not UTF-8 as
# half of a surrogate pair. Windows accepts the same name.
_NAME = "relat\udcf3rio"


@pytest.fixture
def artifacts(tmp_path: Path) -> Path:
    return Path(shutil.copytree(_SAMPLE / "artifacts", tmp_path / "artifacts"))


@pytest.fixture
def attestations(tmp_path: Path) -> Path:
    return Path(shutil.copytree(_SAMPLE / "attestations", tmp_path / "attestations"))


def _run(cli: Cli, tmp_path: Path, *inputs: object) -> tuple[int, str, dict[str, Any]]:
    code, out, err = cli("run", *_IDENTITY, *inputs, "--output-dir", tmp_path / "out")
    assert (tmp_path / "out" / "bundle.json").exists(), err
    bundle = json.loads((tmp_path / "out" / "bundle.json").read_text(encoding="utf-8"))
    return code, out + err, bundle


@pytest.mark.integration
def test_an_approval_in_json_with_an_emoji_counts(
    cli: Cli, tmp_path: Path, artifacts: Path, attestations: Path
) -> None:
    (attestations / "release_approval.yaml").unlink()
    approval = {
        "evidence_type": "release_approval",
        "producer": "Release board",
        "subject_ref": "payments-api",
        "status": "completed",
        "summary": "Approved \U0001f44d",
        "metadata": {"note": "\U0001f44d"},
    }
    (attestations / "release_approval.json").write_text(json.dumps(approval), encoding="utf-8")
    inputs = ["--artifacts-dir", artifacts, "--attestations-dir", attestations]

    code, _, bundle = _run(cli, tmp_path, *inputs)

    assert (code, bundle["summary"]["release_status"]) == (0, "ready")
    assert "collection_errors" not in bundle or bundle["collection_errors"] == []
    kept = [e for e in bundle["evidence"] if e["evidence_type"] == "release_approval"]
    assert [e["summary"] for e in kept] == ["Approved \U0001f44d"]


@pytest.mark.integration
def test_half_a_character_in_a_report_does_not_end_the_run(
    cli: Cli, tmp_path: Path, artifacts: Path, attestations: Path
) -> None:
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {"component": {"type": "application", "name": "cut \ud83d"}},
        "components": [{"type": "library", "name": "x", "version": "1", "purl": "pkg:pypi/x@1"}],
    }
    (artifacts / "cut.cdx.json").write_text(json.dumps(sbom), encoding="utf-8")
    inputs = ["--artifacts-dir", artifacts, "--attestations-dir", attestations]

    code, _, bundle = _run(cli, tmp_path, *inputs)

    assert code == 0
    assert "cut \ufffd" in json.dumps(bundle, ensure_ascii=False)


@pytest.mark.integration
def test_file_names_that_are_not_utf_8_are_recorded(
    cli: Cli, tmp_path: Path, artifacts: Path, attestations: Path
) -> None:
    try:
        (artifacts / f"{_NAME}.txt").write_text("not a report", encoding="utf-8")
    except OSError:
        pytest.skip("this file system has only UTF-8 names")
    (artifacts / f"{_NAME}-bad.sarif").write_text("{", encoding="utf-8")
    shutil.copy(next(artifacts.glob("*.sarif")), artifacts / f"{_NAME}.sarif")
    inputs = ["--artifacts-dir", artifacts, "--attestations-dir", attestations]

    code, text, bundle = _run(cli, tmp_path, *inputs)

    assert code == 0
    assert "relat\ufffdrio.txt" in text
    assert [Path(e["path"]).name for e in bundle["collection_errors"]] == [
        "relat\ufffdrio-bad.sarif"
    ]
    assert "relat\ufffdrio-bad.sarif" in bundle["collection_errors"][0]["reason"]
