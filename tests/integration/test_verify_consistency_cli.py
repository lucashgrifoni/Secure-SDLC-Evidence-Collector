"""``verify --consistency``: whether the summary of a bundle follows from the rest of it."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from tests.conftest import Cli

_SAMPLE = Path("examples/sample_release")
_IDENTITY = [
    *("--application", "payments-api", "--repository", "acme/payments-api"),
    *("--release-id", "2026.04.10", "--commit-sha", "abcdef1234567890"),
]
_ATTESTATIONS: list[str | Path] = ["--attestations-dir", _SAMPLE / "attestations"]
Bundle = dict[str, Any]


def _run(cli: Cli, folder: Path, *options: str | Path) -> Path:
    artifacts = ["--artifacts-dir", _SAMPLE / "artifacts"]
    code, _, err = cli("run", *_IDENTITY, *artifacts, *options, "--output-dir", folder)
    assert code in (0, 1, 2), err
    return folder / "bundle.json"


def _check(cli: Cli, bundle: Path, *options: str) -> tuple[int, list[str]]:
    code, out, err = cli("--json-logs", "verify", bundle, "--consistency", *options)
    assert out, err
    problems: list[str] = json.loads(out)["inconsistencies"]
    return code, problems


def _change(bundle: Path, change: Callable[[Bundle], None]) -> Path:
    data = json.loads(bundle.read_text("utf-8"))
    change(data)
    bundle.write_text(json.dumps(data), encoding="utf-8")
    return bundle


def _control(data: Bundle, status: str) -> Bundle:
    found: Bundle = next(c for c in data["control_evaluations"] if c["evaluation_status"] == status)
    return found


@pytest.mark.integration
@pytest.mark.parametrize(
    "options",
    [
        [],
        _ATTESTATIONS,
        [*_ATTESTATIONS, "--exceptions-dir", _SAMPLE / "exceptions"],
        ["--exceptions-dir", _SAMPLE / "exceptions"],
        ["--risk-mode", "epss-weighted"],
        ["--catalog", "catalog-osps-baseline.yaml"],
    ],
    ids=["gaps", "ready", "waivers", "waived gaps", "risk mode", "other catalog"],
)
def test_a_bundle_of_the_tool_agrees_with_itself(
    cli: Cli, tmp_path: Path, options: list[str | Path]
) -> None:
    assert _check(cli, _run(cli, tmp_path, *options)) == (0, [])


@pytest.mark.integration
def test_the_verdict_of_the_risk_mode_agrees_after_enrich(cli: Cli, tmp_path: Path) -> None:
    bundle = _run(cli, tmp_path / "out", *_ATTESTATIONS, "--risk-mode", "epss-weighted")
    known = _change(bundle, lambda data: None).read_text("utf-8")
    cve = known[known.index("CVE-") :].split('"')[0].split(",")[0].split(" ")[0]
    feed = tmp_path / "kev.json"
    record = {"cveID": cve, "dateAdded": "2024-01-01", "knownRansomwareCampaignUse": "Known"}
    dates = {"catalogVersion": "2026.12.23", "dateReleased": "2026-12-23T00:00:00Z"}
    feed.write_text(json.dumps({**dates, "vulnerabilities": [record]}), encoding="utf-8")
    code, _, err = cli("enrich", bundle, "--kev-feed", feed)
    assert code == 0, err
    assert json.loads(bundle.read_text("utf-8"))["summary"]["release_status"] == "not_ready"

    assert _check(cli, bundle) == (0, [])

    def forge(data: Bundle) -> None:
        data["summary"]["release_status"] = "ready"

    code, problems = _check(cli, _change(bundle, forge))
    assert code == 2
    assert "the risk assessment gives not_ready" in problems[0]


@pytest.mark.integration
def test_evidence_of_another_commit_lowers_the_verdict_and_agrees(cli: Cli, tmp_path: Path) -> None:
    evidence = tmp_path / "evidence.json"
    collect = ["--release-id", "2026.04.10", "--commit-sha", "0123456789abcdef"]
    inputs = ["--artifacts-dir", _SAMPLE / "artifacts", *_ATTESTATIONS]
    code, _, err = cli("collect", *collect, *inputs, "--output", evidence)
    assert code == 0, err
    out = tmp_path / "out"
    cli("evaluate", *_IDENTITY, "--evidence", evidence, "--output-dir", out)
    bundle = out / "bundle.json"
    assert json.loads(bundle.read_text("utf-8"))["summary"]["release_status"] == "conditional"

    assert _check(cli, bundle) == (0, [])

    def forge(data: Bundle) -> None:
        data["summary"]["release_status"] = "ready"

    assert _check(cli, _change(bundle, forge))[0] == 2


def _ready(data: Bundle) -> None:
    data["summary"]["release_status"] = "ready"


def _counts(data: Bundle) -> None:
    summary = data["summary"]
    summary["controls_met"] += summary["controls_missing"]
    summary["controls_missing"] = 0


def _no_gaps(data: Bundle) -> None:
    data["gaps"] = []


def _low_gaps(data: Bundle) -> None:
    for gap in data["gaps"]:
        gap["criticality"] = "low"


def _control_met(data: Bundle) -> None:
    _control(data, "missing")["evaluation_status"] = "met"


def _nothing_missing(data: Bundle) -> None:
    _control(data, "missing")["missing_required_evidence_types"] = []


def _no_critical(data: Bundle) -> None:
    data["summary"]["missing_critical_evidence"] = []


def _confidence(data: Bundle) -> None:
    data["summary"]["confidence_score"] = 1


@pytest.mark.integration
@pytest.mark.parametrize(
    ("forge", "says"),
    [
        (_ready, "summary.release_status is ready"),
        (_counts, "summary.controls_met is"),
        (_no_gaps, "no critical gap for"),
        (_low_gaps, "no critical gap for"),
        (_control_met, "is met, and its missing evidence makes it missing"),
        (_nothing_missing, "is missing, and its missing evidence makes it partial"),
        (_no_critical, "summary.missing_critical_evidence is []"),
        (_confidence, "summary.confidence_score is 1,"),
    ],
)
def test_a_part_that_was_edited_alone_is_found(
    cli: Cli, tmp_path: Path, forge: Callable[[Bundle], None], says: str
) -> None:
    bundle = _change(_run(cli, tmp_path), forge)

    code, problems = _check(cli, bundle)

    assert code == 2
    assert any(says in problem for problem in problems), problems


@pytest.mark.integration
def test_the_terminal_says_what_differs_and_what_agrees(cli: Cli, tmp_path: Path) -> None:
    bundle = _run(cli, tmp_path)
    code, out, _ = cli("verify", bundle, "--consistency")
    assert code == 0
    assert "the parts of the bundle agree" in out

    code, out, _ = cli("verify", _change(bundle, _ready), "--consistency")
    assert code == 2
    assert "inconsistent · summary.release_status is ready" in out


@pytest.mark.integration
def test_the_other_checks_keep_their_result(cli: Cli, tmp_path: Path) -> None:
    bundle = _run(cli, tmp_path)
    pin = cli("verify", bundle)[1].strip()

    assert _check(cli, bundle, "--reports", "--expected", pin) == (0, [])
    assert _check(cli, bundle, "--expected", "0" * 64) == (2, [])
    (tmp_path / "report.md").write_text("# old\n", encoding="utf-8")
    assert _check(cli, bundle, "--reports") == (3, [])
    assert _check(cli, _change(bundle, _ready), "--reports")[0] == 2


@pytest.mark.integration
def test_without_the_option_a_forged_bundle_is_read_as_before(cli: Cli, tmp_path: Path) -> None:
    code, out, _ = cli("--json-logs", "verify", _change(_run(cli, tmp_path), _ready))

    assert code == 0
    assert "inconsistencies" not in json.loads(out)
