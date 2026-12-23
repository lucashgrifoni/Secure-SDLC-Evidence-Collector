"""``verify --consistency``: whether the summary of a bundle follows from the rest of it."""

from __future__ import annotations

import json
import shutil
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
        ["--risk-mode", "epss-weighted"],
        ["--catalog", "catalog-osps-baseline.yaml"],
    ],
    ids=["gaps", "ready", "risk mode", "other catalog"],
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


@pytest.mark.integration
def test_a_changed_artifact_lowers_the_verdict_and_agrees(cli: Cli, tmp_path: Path) -> None:
    artifacts = tmp_path / "artifacts"
    shutil.copytree(_SAMPLE / "artifacts", artifacts)
    evidence, out = tmp_path / "evidence.json", tmp_path / "out"
    root = ["--artifact-root", tmp_path]
    inputs = ["--artifacts-dir", artifacts, *_ATTESTATIONS]
    collect = ["--release-id", "2026.04.10", "--commit-sha", "abcdef1234567890"]
    code, _, err = cli("collect", *collect, *inputs, *root, "--output", evidence)
    assert code == 0, err
    changed = next(p for p in sorted(artifacts.rglob("*.json")) if p.name.startswith("sbom"))
    changed.write_text(changed.read_text("utf-8") + "\n", encoding="utf-8")
    options = ["--evidence", evidence, "--verify-artifacts", *root, "--output-dir", out]
    cli("evaluate", *_IDENTITY, *options)
    bundle = out / "bundle.json"
    data = json.loads(bundle.read_text("utf-8"))
    assert data["summary"]["release_status"] == "conditional"
    assert data["collection_errors"]

    assert _check(cli, bundle) == (0, [])
    assert _check(cli, _change(bundle, _ready))[0] == 2


@pytest.mark.integration
def test_a_waiver_agrees_while_it_is_in_force(cli: Cli, tmp_path: Path) -> None:
    waivers = tmp_path / "waivers"
    waivers.mkdir()
    waiver = {
        **{"exception_id": "EXC-1", "control_id": "ORG-CODE-REVIEW", "approver": "lead"},
        **{"approved_at": "2026-01-01T00:00:00Z", "expires_at": "2099-01-01T00:00:00Z"},
        "justification": "The review of this release is recorded in another system.",
    }
    (waivers / "waiver.json").write_text(json.dumps(waiver), encoding="utf-8")
    bundle = _run(cli, tmp_path / "out", "--exceptions-dir", waivers)
    waived = _control(json.loads(bundle.read_text("utf-8")), "waived")
    assert waived["exception_refs"] == ["EXC-1"]
    assert _check(cli, bundle) == (0, [])

    def expire(data: Bundle) -> None:
        for waiver in data["exceptions"]:
            waiver["approved_at"] = "2020-01-01T00:00:00Z"
            waiver["expires_at"] = "2020-02-01T00:00:00Z"

    code, problems = _check(cli, _change(bundle, expire))
    assert code == 2
    assert "has exception_refs EXC-1, and the evidence and waivers give none" in "\n".join(problems)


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


def _not_applicable(data: Bundle) -> None:
    control = _control(data, "missing")
    control["evaluation_status"], control["missing_required_evidence_types"] = "not_applicable", []
    control["missing_recommended_evidence_types"] = []


def _met_by_nothing(data: Bundle) -> None:
    _not_applicable(data)
    _control(data, "not_applicable")["evaluation_status"] = "met"


def _failed_evidence(data: Bundle) -> None:
    ref = _control(data, "met")["evidence_refs"][0]
    next(e for e in data["evidence"] if e["evidence_id"] == ref)["status"] = "failed"


def _low_confidence(data: Bundle) -> None:
    ref = _control(data, "met")["evidence_refs"][0]
    next(e for e in data["evidence"] if e["evidence_id"] == ref)["confidence"] = "low"


def _hidden_record(data: Bundle) -> None:
    ref = _control(data, "met")["evidence_refs"][0]
    record = dict(next(e for e in data["evidence"] if e["evidence_id"] == ref))
    data["evidence"].append({**record, "evidence_id": "EV-HIDDEN"})


def _evidence_of_a_missing_type(data: Bundle) -> None:
    record = json.loads(json.dumps(data["evidence"][0]))
    record["evidence_id"], record["status"] = "EV-ADDED", "passed"
    record["evidence_type"] = _control(data, "missing")["missing_required_evidence_types"][0]
    data["evidence"].append(record)


def _mode_off(data: Bundle) -> None:
    summary = data["summary"]
    counts = ("exploitable_cve_count", "kev_cve_count", "kev_ransomware_cve_count")
    summary["risk_assessment"] = {
        **dict.fromkeys([*counts, "high_epss_cve_count"], 0),
        **{"mode": "off", "epss_percentile_threshold": 0.7},
        "base_release_status": summary["release_status"],
    }
    summary["release_status"] = "ready"


def _other_release(data: Bundle) -> None:
    data["evidence"][0]["release_id"] = "2025.01.01"


def _control_count(data: Bundle) -> None:
    data["catalog"]["control_count"] += 1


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
        (_control_met, "has evaluation_status met, and the evidence and waivers give missing"),
        (
            _nothing_missing,
            "has evaluation_status missing, and the evidence and waivers give partial",
        ),
        (_not_applicable, "names no evidence, neither present nor missing"),
        (_met_by_nothing, "names no evidence, neither present nor missing"),
        (_failed_evidence, "has evaluation_status met, and the evidence and waivers give missing"),
        (_low_confidence, "has confidence high, and the evidence and waivers give low"),
        (_hidden_record, "EV-HIDDEN"),
        (_evidence_of_a_missing_type, "give EV-ADDED"),
        (_other_release, "is of another release or commit, and no collection error says so"),
        (_control_count, "catalog.control_count is 14, and 13 are evaluated"),
        (_mode_off, "has the mode off, which writes no assessment"),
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
