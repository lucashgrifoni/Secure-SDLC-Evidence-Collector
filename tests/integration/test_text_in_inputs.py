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


def _run(
    cli: Cli, tmp_path: Path, *inputs: object, options: tuple[str, ...] = ()
) -> tuple[int, str, dict[str, Any]]:
    code, out, err = cli(*options, "run", *_IDENTITY, *inputs, "--output-dir", tmp_path / "out")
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


@pytest.fixture
def odd_names(artifacts: Path) -> Path:
    """The sample artifacts, with three more files whose names are not UTF-8."""
    try:
        (artifacts / f"{_NAME}.txt").write_text("not a report", encoding="utf-8")
    except OSError:
        pytest.skip("this file system has only UTF-8 names")
    shutil.copy(artifacts / "semgrep.sarif", artifacts / f"{_NAME}.sarif")
    (artifacts / f"{_NAME}-bad.sarif").write_text("{", encoding="utf-8")
    return artifacts


@pytest.mark.integration
def test_file_names_that_are_not_utf_8_are_recorded(
    cli: Cli, tmp_path: Path, odd_names: Path, attestations: Path
) -> None:
    inputs = ["--artifacts-dir", odd_names, "--attestations-dir", attestations]

    code, text, bundle = _run(cli, tmp_path, *inputs, "--artifact-root", tmp_path)

    assert code == 0
    assert r"relat\udcf3rio.txt" in text
    (error,) = bundle["collection_errors"]
    assert error["path"] == "artifacts/relat\ufffdrio-bad.sarif"
    assert error["path"] in error["reason"]
    assert "artifacts/relat\ufffdrio.sarif" in {
        e["raw"]["artifact_path"] for e in bundle["evidence"] if e.get("raw")
    }


@pytest.mark.integration
def test_the_log_lines_of_such_a_run_are_json(
    cli: Cli, tmp_path: Path, odd_names: Path, attestations: Path
) -> None:
    inputs = ["--artifacts-dir", odd_names, "--attestations-dir", attestations]

    code, text, _ = _run(cli, tmp_path, *inputs, options=("--json-logs",))

    assert code == 0
    assert "relat\ufffdrio.txt" in text
    assert r"\udcf3" not in text


@pytest.mark.integration
def test_collect_and_evaluate_agree_with_run_on_such_a_name(
    cli: Cli, tmp_path: Path, odd_names: Path, attestations: Path
) -> None:
    inputs = ["--artifacts-dir", odd_names, "--attestations-dir", attestations]
    _, _, whole = _run(cli, tmp_path, *inputs, "--artifact-root", tmp_path)
    collected = tmp_path / "evidence.json"

    code, _, err = cli(
        "collect", *_RELEASE, *inputs, "--artifact-root", tmp_path, "--output", collected
    )
    assert code == 0, err
    ignored = json.loads(collected.read_text(encoding="utf-8"))["ignored_files"]
    assert ignored == ["artifacts/relat\ufffdrio.txt"]

    split = tmp_path / "split"
    code, _, err = cli("evaluate", *_IDENTITY, "--evidence", collected, "--output-dir", split)
    assert code == 0, err
    bundle = json.loads((split / "bundle.json").read_text(encoding="utf-8"))
    assert [e["raw"] for e in bundle["evidence"]] == [e["raw"] for e in whole["evidence"]]
    assert bundle["collection_errors"] == whole["collection_errors"]
