"""What `evaluate` makes of an evidence file that is not exactly what `collect` wrote.

The file travels between two pipeline steps, and people merge or edit it on the
way. `evaluate` used to stop on input `run` accepts (the same artifact collected
twice), to answer a null `collection_errors` with a bare `TypeError`, and to
read a misspelled `collection_errors` as "nothing failed to parse".
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from evidence_collector.cli._exit_codes import EXIT_INPUT_ERROR
from evidence_collector.cli.main import app

_RELEASE = ["--release-id", "2026.04.10", "--commit-sha", "abcdef1234567890"]


@pytest.fixture(scope="module")
def collected(tmp_path_factory: pytest.TempPathFactory) -> str:
    """The evidence file `collect` writes for the sample release, as text."""
    sample = Path(__file__).resolve().parents[2] / "examples" / "sample_release"
    output = tmp_path_factory.mktemp("collected") / "evidence.json"
    # fmt: off
    result = CliRunner().invoke(
        app,
        [
            "collect", *_RELEASE,
            "--artifacts-dir", str(sample / "artifacts"),
            "--attestations-dir", str(sample / "attestations"),
            "--output", str(output),
        ],
    )
    # fmt: on
    assert result.exit_code == 0, result.output
    return output.read_text(encoding="utf-8")


def _evaluate(tmp_path: Path, data: Any, *root_flags: str) -> Any:
    evidence = tmp_path / "evidence.json"
    evidence.write_text(json.dumps(data), encoding="utf-8")
    # fmt: off
    return CliRunner().invoke(
        app,
        [
            *root_flags, "evaluate", "--evidence", str(evidence), *_RELEASE,
            "--application", "payments-api", "--repository", "acme/payments-api",
            "--output-dir", str(tmp_path / "out"),
        ],
    )
    # fmt: on


def _failure(result: Any) -> dict[str, Any]:
    """The one event a refused evidence file produces."""
    assert result.exit_code == EXIT_INPUT_ERROR, result.output
    (event,) = [json.loads(line) for line in result.stdout.splitlines()]
    assert event["event"] == "evaluate_failed"
    return dict(event)


def test_the_same_artifact_collected_twice_counts_once(tmp_path: Path, collected: str) -> None:
    """Two CI jobs that both pick up the SBOM, merged into one file."""
    data = json.loads(collected)
    again = {**data["evidence"][0], "collected_at": "2026-01-01T00:00:00Z"}
    data["evidence"].append(again)

    result = _evaluate(tmp_path, data)

    assert result.exit_code == 0, result.output
    bundle = json.loads((tmp_path / "out" / "bundle.json").read_text(encoding="utf-8"))
    assert len(bundle["evidence"]) == len(data["evidence"]) - 1
    assert bundle["summary"]["release_status"] == "ready"


def test_two_different_records_under_one_id_are_refused_by_name(
    tmp_path: Path, collected: str
) -> None:
    data = json.loads(collected)
    first = data["evidence"][0]
    data["evidence"].append({**first, "status": "failed"})

    event = _failure(_evaluate(tmp_path, data, "--json-logs"))

    assert first["evidence_id"] in event["reason"]
    assert "evidence.json" in event["reason"]
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("value", [None, 5], ids=["null", "number"])
def test_collection_errors_that_are_not_a_list_name_the_file_and_the_key(
    tmp_path: Path, collected: str, value: object
) -> None:
    data = {**json.loads(collected), "collection_errors": value}

    event = _failure(_evaluate(tmp_path, data, "--json-logs"))

    assert "evidence.json" in event["reason"]
    assert "`collection_errors`" in event["reason"]


def test_a_misspelled_key_is_named_in_a_warning(
    tmp_path: Path, collected: str, caplog: pytest.LogCaptureFixture
) -> None:
    data = json.loads(collected)
    del data["collection_errors"]
    data["colection_errors"] = [{"path": "sast.sarif", "reason": "truncated"}]

    result = _evaluate(tmp_path, data)

    assert result.exit_code == 0, result.output
    warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert any("'colection_errors'" in w and "evidence.json" in w for w in warnings), warnings


def test_the_file_collect_writes_raises_no_warning(
    tmp_path: Path, collected: str, caplog: pytest.LogCaptureFixture
) -> None:
    assert _evaluate(tmp_path, json.loads(collected)).exit_code == 0
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]
