"""`evaluate` and `bundle` take the evidence of several `collect` runs, one per CI job."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from evidence_collector.application.integrity import structural_sha256
from tests.conftest import Cli

_ANCHOR = ["--release-id", "2026.04.10", "--commit-sha", "abc123def4567890"]
_IDENTITY = ["--application", "payments-api", "--repository", "acme/payments-api", *_ANCHOR]


def _collect(cli: Cli, output: Path, option: str, directory: Path) -> Path:
    code, _, err = cli("collect", *_ANCHOR, option, str(directory), "--output", str(output))
    assert code == 0, err
    return output


@pytest.fixture
def jobs(cli: Cli, tmp_path: Path, sample_release_root: Path) -> list[Path]:
    """What two CI jobs wrote, in the order `run` reads the same folders."""
    return [
        _collect(
            cli, tmp_path / "scans.json", "--artifacts-dir", sample_release_root / "artifacts"
        ),
        _collect(
            cli,
            tmp_path / "attestations.json",
            "--attestations-dir",
            sample_release_root / "attestations",
        ),
    ]


def _evaluate(
    cli: Cli, output: Path, files: list[Path], command: str = "evaluate"
) -> tuple[int, dict[str, Any], str]:
    evidence = [argument for file in files for argument in ("--evidence", str(file))]
    code, _, err = cli(command, *_IDENTITY, *evidence, "--output-dir", str(output))
    path = output / "bundle.json"
    return code, json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}, err


def _ids(bundle: dict[str, Any]) -> list[str]:
    return [record["evidence_id"] for record in bundle["evidence"]]


@pytest.mark.parametrize("command", ["evaluate", "bundle"])
def test_the_evidence_of_every_file_counts(
    cli: Cli, tmp_path: Path, jobs: list[Path], sample_release_root: Path, command: str
) -> None:
    folders = [
        argument
        for option in ("artifacts", "attestations")
        for argument in (f"--{option}-dir", str(sample_release_root / option))
    ]
    cli("run", *_IDENTITY, *folders, "--output-dir", str(tmp_path / "run"))
    expected = json.loads((tmp_path / "run" / "bundle.json").read_text(encoding="utf-8"))

    _, bundle, _ = _evaluate(cli, tmp_path / "out", jobs, command)

    assert _ids(bundle) == _ids(expected)
    digests = {structural_sha256(tmp_path / name / "bundle.json") for name in ("run", "out")}
    assert len(digests) == 1, "one step or several, the same bundle"


def test_the_order_of_the_files_changes_no_verdict(
    cli: Cli, tmp_path: Path, jobs: list[Path]
) -> None:
    _, bundle, _ = _evaluate(cli, tmp_path / "a", jobs)
    _, other, _ = _evaluate(cli, tmp_path / "b", jobs[::-1])

    assert _ids(other) != _ids(bundle), "the bundle keeps the order given"
    assert sorted(_ids(other)) == sorted(_ids(bundle))
    assert other["summary"] == bundle["summary"]


def test_a_record_in_two_files_is_kept_once(cli: Cli, tmp_path: Path, jobs: list[Path]) -> None:
    """A later job that collects the same artifact again gives it another time."""
    again = json.loads(jobs[0].read_text(encoding="utf-8"))
    for record in again["evidence"]:
        record["collected_at"] = "2030-01-01T00:00:00Z"
    copy = tmp_path / "again.json"
    copy.write_text(json.dumps(again), encoding="utf-8")

    _, once, _ = _evaluate(cli, tmp_path / "a", jobs[:1])
    _, twice, _ = _evaluate(cli, tmp_path / "b", [jobs[0], copy])

    assert _ids(twice) == _ids(once)


def test_two_files_that_disagree_about_a_record_are_refused(
    cli: Cli, tmp_path: Path, jobs: list[Path]
) -> None:
    edited = json.loads(jobs[0].read_text(encoding="utf-8"))
    edited["evidence"][0]["status"] = "failed"
    other = tmp_path / "edited.json"
    other.write_text(json.dumps(edited), encoding="utf-8")

    code, bundle, err = _evaluate(cli, tmp_path / "out", [jobs[0], other])

    assert code == 3
    assert bundle == {}
    assert "edited.json" in err
    assert edited["evidence"][0]["evidence_id"] in err


def test_an_error_that_two_jobs_had_is_recorded_once(cli: Cli, tmp_path: Path) -> None:
    files = []
    for name, errors in (("a", ["gone", "a only"]), ("b", ["gone", "b only"])):
        file = tmp_path / f"{name}.json"
        found = [{"path": path, "reason": "not found"} for path in errors]
        file.write_text(json.dumps({"evidence": [], "collection_errors": found}), encoding="utf-8")
        files.append(file)

    _, bundle, _ = _evaluate(cli, tmp_path / "out", files)

    assert [e["path"] for e in bundle["collection_errors"]] == ["gone", "a only", "b only"]


def test_the_file_that_cannot_be_used_is_named(cli: Cli, tmp_path: Path, jobs: list[Path]) -> None:
    broken = tmp_path / "broken.json"
    broken.write_text("{", encoding="utf-8")

    code, bundle, err = _evaluate(cli, tmp_path / "out", [jobs[0], broken])

    assert code == 3
    assert bundle == {}
    assert "broken.json" in err
    assert "scans.json" not in err
