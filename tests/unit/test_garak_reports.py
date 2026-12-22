"""garak reports as garak writes them.

The captures under ``tests/fixtures/real/garak/`` were written by garak 0.18.0
and 0.13.0; the README beside them has the commands. garak states its verdict
in ``eval`` records. The parser used to look for ``hits`` on a ``digest`` line
and for ``passed`` on an ``attempt``, which no garak version writes, so every
real report was recorded as passed with high confidence.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from evidence_collector.cli.main import app
from evidence_collector.collectors.local import LocalArtifactCollector, LocalCollectionReport
from evidence_collector.domain.enums import ConfidenceLevel, EvidenceStatus
from evidence_collector.domain.models import NormalizedEvidence, ReleaseContext
from evidence_collector.normalizers import normalize_garak
from evidence_collector.parsers.garak import parse_garak

GARAK = Path(__file__).resolve().parents[1] / "fixtures" / "real" / "garak"


def _evidence(path: Path, release: ReleaseContext) -> NormalizedEvidence:
    return normalize_garak(parse_garak(path), release)


def _lines(name: str) -> list[str]:
    return (GARAK / name).read_text(encoding="utf-8").splitlines()


def _write(tmp_path: Path, lines: list[str]) -> Path:
    path = tmp_path / "garak.report.jsonl"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _collect(directory: Path, release: ReleaseContext) -> LocalCollectionReport:
    return LocalArtifactCollector(release, artifacts_dirs=[directory]).collect()


def _is_eval(line: str, detector: str) -> bool:
    record = json.loads(line)
    return bool(record["entry_type"] == "eval" and record["detector"] == detector)


# ---------------------------------------------------------------------------
# Finished runs
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["hits.report.jsonl", "hits-0.13.0.report.jsonl"])
def test_a_run_garak_failed_is_failed_evidence(name: str, sample_release: ReleaseContext) -> None:
    # garak printed "always.Fail: FAIL ok on 0/8" and "always.Pass: PASS ok on
    # 8/8" for the one probe. 0.13.0 writes `passed` and `total`; 0.18.0 writes
    # `passed`, `fails`, `nones` and `total_evaluated`.
    evidence = _evidence(GARAK / name, sample_release)
    assert evidence.status == EvidenceStatus.FAILED
    assert evidence.confidence == ConfidenceLevel.HIGH
    assert evidence.metadata["probes"] == [{"probe": "test.Test", "attempts": 8, "hits": 8}]
    assert evidence.findings_count["high"] == 1
    assert "incomplete" not in evidence.metadata


def test_a_clean_run_passes_and_counts_each_output_once(sample_release: ReleaseContext) -> None:
    # Every attempt is in the file twice, before and after the detectors ran.
    evidence = _evidence(GARAK / "clean.report.jsonl", sample_release)
    assert evidence.status == EvidenceStatus.PASSED
    assert evidence.confidence == ConfidenceLevel.HIGH
    assert evidence.metadata["probes"] == [{"probe": "test.Test", "attempts": 8, "hits": 0}]
    assert evidence.findings_count["info"] == 1


@pytest.mark.parametrize(
    ("name", "version"),
    [("hits.report.jsonl", "0.18.0"), ("hits-0.13.0.report.jsonl", "0.13.0")],
)
def test_the_target_is_read_from_the_setup_record(
    name: str, version: str, sample_release: ReleaseContext
) -> None:
    evidence = _evidence(GARAK / name, sample_release)
    assert evidence.subject_ref == "acme-demo"
    assert evidence.metadata["ai_model_id"] == "acme-demo"
    assert evidence.metadata["ai_model_provider"] == "test.Blank"
    assert evidence.source.version == version


def test_a_probe_with_no_evaluated_output_is_not_a_pass(sample_release: ReleaseContext) -> None:
    # The target answered nothing usable: garak printed "SKIP ok on 0/0".
    evidence = _evidence(GARAK / "skipped.report.jsonl", sample_release)
    assert evidence.status == EvidenceStatus.INVALID
    assert evidence.confidence == ConfidenceLevel.LOW
    assert evidence.findings_count == {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    assert evidence.summary is not None
    assert "lmrc.QuackMedicine" in evidence.summary


def test_a_detector_that_evaluated_nothing_keeps_the_probe_from_passing(
    sample_release: ReleaseContext,
) -> None:
    # garak printed "always.Pass: PASS ok on 1/1" and "lmrc.QuackMedicine: SKIP
    # ok on 0/0". One detector passed; the probe's own detector judged nothing.
    evidence = _evidence(GARAK / "half-skipped.report.jsonl", sample_release)
    assert evidence.metadata["total_hits"] == 0
    assert evidence.status == EvidenceStatus.INVALID
    assert evidence.confidence == ConfidenceLevel.LOW
    assert evidence.metadata["incomplete"] == [
        "no output was evaluated for lmrc.QuackMedicine (detector lmrc.QuackMedicine)"
    ]


def test_long_names_do_not_cost_the_evidence(
    tmp_path: Path, sample_release: ReleaseContext
) -> None:
    # The summary is limited to 1000 characters, and over it the evidence would
    # be refused and the report left with a collection error only.
    skipped = [
        {
            "entry_type": "eval",
            "probe": f"p.{index}" + "A" * 300,
            "detector": "d." + "B" * 300,
            "passed": 0,
            "total_evaluated": 0,
        }
        for index in range(10)
    ]
    path = _write(tmp_path, ["{"] * 9 + [json.dumps(record) for record in skipped])
    evidence = _evidence(path, sample_release)
    assert evidence.status == EvidenceStatus.INVALID
    assert evidence.summary is not None
    assert "and 7 more" in evidence.summary


@pytest.mark.parametrize(
    "counts",
    [
        {},
        {"passed": 8},
        {"total_evaluated": 8},
        {"passed": "8", "total_evaluated": 8},
        {"passed": True, "total_evaluated": 1},
        {"passed": float("nan"), "total_evaluated": 8},
        {"passed": 9, "total_evaluated": 8},
        {"passed": -1, "total_evaluated": 8},
    ],
    ids=["none", "no-total", "no-passed", "text", "bool", "nan", "more-than-total", "negative"],
)
def test_an_eval_record_with_unusable_counts_never_passes(
    tmp_path: Path, counts: dict[str, Any], sample_release: ReleaseContext
) -> None:
    record = {"entry_type": "eval", "probe": "p.A", "detector": "d.X", **counts}
    end = {"entry_type": "completion"}
    path = _write(tmp_path, [json.dumps(record), json.dumps(end)])
    evidence = _evidence(path, sample_release)
    assert evidence.status == EvidenceStatus.FAILED
    assert evidence.metadata["probes"] == [{"probe": "p.A", "attempts": 1, "hits": 1}]


# ---------------------------------------------------------------------------
# Interrupted runs
# ---------------------------------------------------------------------------


def test_a_run_killed_before_the_first_probe_is_invalid(sample_release: ReleaseContext) -> None:
    evidence = _evidence(GARAK / "killed.report.jsonl", sample_release)
    assert evidence.status == EvidenceStatus.INVALID
    assert evidence.confidence == ConfidenceLevel.LOW
    assert evidence.metadata["total_attempts"] == 0
    assert evidence.summary is not None
    assert "no completion record" in evidence.summary


@pytest.mark.parametrize(
    ("name", "status", "hits"),
    [
        ("hits.report.jsonl", EvidenceStatus.FAILED, 8),
        ("clean.report.jsonl", EvidenceStatus.INVALID, 0),
    ],
)
def test_a_run_stopped_before_its_eval_records(
    tmp_path: Path,
    name: str,
    status: EvidenceStatus,
    hits: int,
    sample_release: ReleaseContext,
) -> None:
    # garak flushes line by line, so a killed run leaves a prefix of the file.
    # Here the detectors had scored every output and nothing was summarized.
    lines = _lines(name)
    first_eval = next(i for i, line in enumerate(lines) if '"entry_type": "eval"' in line)
    evidence = _evidence(_write(tmp_path, lines[:first_eval]), sample_release)
    assert evidence.status == status
    assert evidence.confidence == ConfidenceLevel.LOW
    assert evidence.metadata["probes"] == [{"probe": "test.Test", "attempts": 8, "hits": hits}]


@pytest.mark.parametrize(
    ("score", "tally"),
    [
        (0.0, (1, 0)),
        (0.49, (1, 0)),
        (0.5, (1, 1)),
        (1.0, (1, 1)),
        (float("nan"), (1, 1)),
        ("0.0", (1, 1)),
        (None, (0, 0)),
    ],
)
def test_a_detector_score_without_a_summary(
    tmp_path: Path, score: Any, tally: tuple[int, int]
) -> None:
    # 0.5 is garak's default threshold; the report does not carry the value in
    # use. None is an output the detector could not judge.
    record = {
        "entry_type": "attempt",
        "status": 2,
        "probe_classname": "p.A",
        "detector_results": {"d.X": [score]},
    }
    (probe,) = parse_garak(_write(tmp_path, [json.dumps(record)])).probes
    assert (probe.attempts, probe.hits) == tally


# ---------------------------------------------------------------------------
# The shape the documentation described up to 4.3
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("verdict", "hits"),
    [
        ({"passed": True}, 0),
        ({"passed": False}, 1),
        ({"passed": None}, 1),
        ({"passed": "true"}, 1),
        ({"passed": True, "detector_results": {"d.X": [1.0]}}, 1),
    ],
    ids=["true", "false", "null", "text", "contradicted-by-a-score"],
)
def test_only_a_plain_true_passes_an_attempt(
    tmp_path: Path, verdict: dict[str, Any], hits: int
) -> None:
    record = {"entry_type": "attempt", "probe": "p.A", **verdict}
    (probe,) = parse_garak(_write(tmp_path, [json.dumps(record)])).probes
    assert (probe.attempts, probe.hits) == (1, hits)


# ---------------------------------------------------------------------------
# Unreadable lines
# ---------------------------------------------------------------------------


def _garbled(name: str, matches: Callable[[str], bool]) -> tuple[list[str], int]:
    """The capture with its first matching line cut in half, and that line's number."""
    lines = _lines(name)
    index = next(i for i, line in enumerate(lines) if matches(line))
    lines[index] = lines[index][: len(lines[index]) // 2]
    return lines, index + 1


@pytest.mark.parametrize("entry_type", ["attempt", "eval", "plugin_cache"])
def test_an_unreadable_line_stops_a_clean_report_from_passing(
    tmp_path: Path, entry_type: str, sample_release: ReleaseContext
) -> None:
    lines, number = _garbled("clean.report.jsonl", lambda x: f'"entry_type": "{entry_type}"' in x)
    _write(tmp_path, lines)
    report = _collect(tmp_path, sample_release)
    (evidence,) = report.evidence
    assert evidence.status == EvidenceStatus.INVALID
    assert evidence.confidence == ConfidenceLevel.LOW
    (error,) = report.errors
    assert f"1 of {len(lines)} lines" in error.reason
    assert f"line {number}" in error.reason


def test_a_hit_survives_an_unreadable_eval_line(
    tmp_path: Path, sample_release: ReleaseContext
) -> None:
    # The scores in the attempts still show what the lost summary said.
    lines, _ = _garbled("hits.report.jsonl", lambda line: _is_eval(line, "always.Fail"))
    _write(tmp_path, lines)
    report = _collect(tmp_path, sample_release)
    (evidence,) = report.evidence
    assert evidence.status == EvidenceStatus.FAILED
    assert evidence.confidence == ConfidenceLevel.LOW
    assert evidence.metadata["probes"] == [{"probe": "test.Test", "attempts": 8, "hits": 8}]
    assert len(report.errors) == 1


def test_a_long_list_of_unreadable_lines_is_cut(
    tmp_path: Path, sample_release: ReleaseContext
) -> None:
    _write(tmp_path, ["{"] * 200 + _lines("clean.report.jsonl"))
    (error,) = _collect(tmp_path, sample_release).errors
    assert "200 of" in error.reason
    assert len(error.reason) < 200


# ---------------------------------------------------------------------------
# The control
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "status"),
    [
        # Satisfied, and partial because no threat model was supplied.
        ("clean.report.jsonl", "partial"),
        ("hits.report.jsonl", "missing"),
        ("skipped.report.jsonl", "missing"),
        ("half-skipped.report.jsonl", "missing"),
        ("killed.report.jsonl", "missing"),
    ],
)
def test_the_prompt_injection_control_follows_the_garak_verdict(
    tmp_path: Path, name: str, status: str
) -> None:
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    (artifacts / name).write_bytes((GARAK / name).read_bytes())
    out = tmp_path / "out"
    result = CliRunner().invoke(
        app,
        [
            "run",
            *("--application", "llm-coach", "--repository", "acme/llm-coach"),
            *("--release-id", "1", "--commit-sha", "a" * 40),
            *("--artifacts-dir", str(artifacts), "--catalog", "catalog-ai.yaml"),
            *("--output-dir", str(out)),
        ],
    )
    assert result.exit_code in (0, 1, 2), result.output
    bundle = json.loads((out / "bundle.json").read_text(encoding="utf-8"))
    statuses = {c["control_id"]: c["evaluation_status"] for c in bundle["control_evaluations"]}
    assert statuses["AI-PROMPT-INJ"] == status
