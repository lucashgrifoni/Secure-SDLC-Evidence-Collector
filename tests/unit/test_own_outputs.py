"""What this tool writes is a conclusion, so it never comes back as evidence."""

from __future__ import annotations

import base64
import json
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from evidence_collector.cli.main import app
from evidence_collector.collectors.local import LocalArtifactCollector, LocalCollectionReport
from evidence_collector.domain.models import ReleaseContext
from evidence_collector.exporters.intoto import PREDICATE_TYPE_NAMES, VERIFIER_ID_BASE

SAMPLE = Path("examples/sample_release")
CONTEXT = [
    "--application",
    "payments-api",
    "--repository",
    "acme/payments-api",
    "--release-id",
    "2026.04.10",
    "--commit-sha",
    "abc123def4567890",
]


def _cli(*arguments: str | Path) -> None:
    result = CliRunner().invoke(app, [str(argument) for argument in arguments])
    assert result.exit_code == 0, result.output


@pytest.fixture(scope="module")
def bundle(tmp_path_factory: pytest.TempPathFactory) -> Path:
    output = tmp_path_factory.mktemp("own") / "out"
    _cli(
        "run",
        *CONTEXT,
        *("--artifacts-dir", SAMPLE / "artifacts"),
        *("--attestations-dir", SAMPLE / "attestations"),
        *("--exceptions-dir", SAMPLE / "exceptions"),
        *("--output-dir", output),
        *("--fail-on", "conditional"),
        *("--artifact-digest", "sha256:" + "ab" * 32),
    )
    return output / "bundle.json"


def _collect(directory: Path) -> LocalCollectionReport:
    release = ReleaseContext(release_id="1.0.0", commit_sha="abc123def4567890")
    return LocalArtifactCollector(release, artifacts_dirs=[directory]).collect()


def _encoded(statement: dict[str, Any]) -> str:
    return base64.b64encode(json.dumps(statement).encode()).decode()


def _dsse(statement: dict[str, Any]) -> dict[str, Any]:
    return {
        "payloadType": "application/vnd.in-toto+json",
        "payload": _encoded(statement),
        "signatures": [{"sig": "x"}],
    }


def _sigstore(statement: dict[str, Any]) -> dict[str, Any]:
    media_type = "application/vnd.dev.sigstore.bundle.v0.3+json"
    return {"mediaType": media_type, "dsseEnvelope": _dsse(statement)}


def _github_entry(statement: dict[str, Any]) -> dict[str, Any]:
    return {"bundle": _sigstore(statement)}


def _npm_entry(statement: dict[str, Any]) -> dict[str, Any]:
    return {"predicateType": statement["predicateType"], **_github_entry(statement)}


def _pypi_attestation(statement: dict[str, Any]) -> dict[str, Any]:
    return {"version": 1, "envelope": {"statement": _encoded(statement), "signature": "x"}}


#: Every document one Statement can arrive in, by file name.
ENVELOPES: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
    "statement.json": lambda statement: statement,
    "dsse.json": _dsse,
    "dsse.jsonl": _dsse,
    "sigstore.jsonl": _sigstore,
    "github.json": lambda statement: {"attestations": [_github_entry(statement)]},
    "npm.json": lambda statement: {"attestations": [_npm_entry(statement)]},
    "pypi.json": lambda statement: {
        "version": 1,
        "attestation_bundles": [{"attestations": [_pypi_attestation(statement)]}],
    },
    "pypi-attestation.json": _pypi_attestation,
}


def _export(bundle: Path, directory: Path, predicate_type: str) -> dict[str, Any]:
    exported = directory / "statement.json"
    resource = ["--resource-uri", "pkg:pypi/payments-api@1.0"] if predicate_type == "vsa" else []
    _cli("statement", bundle, "--output", exported, "--predicate-type", predicate_type, *resource)
    statement: dict[str, Any] = json.loads(exported.read_text(encoding="utf-8"))
    return statement


def _artifacts(tmp_path: Path, name: str, content: str) -> Path:
    directory = tmp_path / "artifacts"
    directory.mkdir()
    (directory / name).write_text(content, encoding="utf-8")
    return directory


@pytest.mark.parametrize("predicate_type", PREDICATE_TYPE_NAMES)
@pytest.mark.parametrize("name", ENVELOPES)
def test_an_exported_statement_is_ignored(
    tmp_path: Path, bundle: Path, predicate_type: str, name: str
) -> None:
    document = ENVELOPES[name](_export(bundle, tmp_path, predicate_type))
    report = _collect(_artifacts(tmp_path, name, json.dumps(document)))
    assert report.evidence == []
    assert report.errors == []
    assert [path.name for path in report.ignored] == [name]


@pytest.mark.parametrize("name", ENVELOPES)
def test_a_failed_vsa_is_ignored(tmp_path: Path, bundle: Path, name: str) -> None:
    """In the wrappers of GitHub and npm nobody reads the result, so FAILED would count too."""
    statement = _export(bundle, tmp_path, "vsa")
    statement["predicate"] |= {"verificationResult": "FAILED", "verifiedLevels": ["FAILED"]}
    report = _collect(_artifacts(tmp_path, name, json.dumps(ENVELOPES[name](statement))))
    assert (report.evidence, report.errors, len(report.ignored)) == ([], [], 1)


@pytest.mark.parametrize(
    "verifier", ["https://example.com/verifier", f"{VERIFIER_ID_BASE}-fork/v1"]
)
def test_a_vsa_of_another_verifier_is_still_evidence(
    tmp_path: Path, bundle: Path, verifier: str
) -> None:
    statement = _export(bundle, tmp_path, "vsa")
    statement["predicate"]["verifier"]["id"] = verifier
    report = _collect(_artifacts(tmp_path, "vsa.json", json.dumps(statement)))
    assert [evidence.producer for evidence in report.evidence] == [verifier]


@pytest.mark.parametrize(
    "command",
    [["sarif"], ["vex"], ["guac"], ["oscal", "--kind", "assessment-results", "--bundle"]],
    ids=lambda command: command[0],
)
def test_every_other_export_is_ignored(tmp_path: Path, bundle: Path, command: list[str]) -> None:
    directory = tmp_path / "artifacts"
    directory.mkdir()
    _cli(*command, bundle, "--output", directory / "export.json")
    report = _collect(directory)
    assert (report.evidence, report.errors, len(report.ignored)) == ([], [], 1)


def test_the_output_directory_itself_is_ignored(bundle: Path) -> None:
    report = _collect(bundle.parent)
    assert (report.evidence, report.errors) == ([], [])
    assert {path.name for path in report.ignored} == {"bundle.json", "report.md", "summary.html"}


def _own_and_foreign(bundle: Path, directory: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    own = _export(bundle, directory, "svr")
    foreign = json.loads(json.dumps(own))
    foreign["predicate"]["verifier"]["id"] = "https://example.com/verifier"
    return own, foreign


def test_a_foreign_statement_next_to_an_own_one_is_still_collected(
    tmp_path: Path, bundle: Path, caplog: pytest.LogCaptureFixture
) -> None:
    lines = "\n".join(json.dumps(item) for item in _own_and_foreign(bundle, tmp_path))
    report = _collect(_artifacts(tmp_path, "both.jsonl", lines))
    assert [evidence.producer for evidence in report.evidence] == ["https://example.com/verifier"]
    assert report.errors == []
    assert "Skipped 1 Statement(s) in" in caplog.text


def _signed_whole(content: dict[str, Any]) -> dict[str, Any]:
    """What `cosign attest --predicate` and actions/attest make of a file with ``content``."""
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": "https://example.com/release/v1",
        "subject": [{"name": "app", "digest": {"sha256": "ab" * 32}}],
        "predicate": content,
    }


@pytest.mark.parametrize("name", ENVELOPES)
@pytest.mark.parametrize("given", [dict, _dsse, _sigstore, _signed_whole])
@pytest.mark.parametrize("predicate_type", ["evidence-bundle", "svr", "vsa"])
def test_an_exported_file_that_was_signed_as_a_whole_is_ignored(
    tmp_path: Path,
    bundle: Path,
    predicate_type: str,
    given: Callable[[dict[str, Any]], dict[str, Any]],
    name: str,
) -> None:
    signed = _signed_whole(given(_export(bundle, tmp_path, predicate_type)))
    report = _collect(_artifacts(tmp_path, name, json.dumps(ENVELOPES[name](signed))))
    assert (report.evidence, report.errors, len(report.ignored)) == ([], [], 1)


def test_a_foreign_statement_that_was_signed_as_a_whole_is_still_collected(
    tmp_path: Path, bundle: Path
) -> None:
    _, foreign = _own_and_foreign(bundle, tmp_path)
    report = _collect(_artifacts(tmp_path, "whole.json", json.dumps(_signed_whole(foreign))))
    assert len(report.evidence) == 1


@pytest.mark.parametrize("entry", [_github_entry, _npm_entry])
def test_an_own_statement_does_not_count_in_a_registry_document(
    tmp_path: Path,
    bundle: Path,
    caplog: pytest.LogCaptureFixture,
    entry: Callable[[dict[str, Any]], dict[str, Any]],
) -> None:
    entries = [entry(statement) for statement in _own_and_foreign(bundle, tmp_path)]
    report = _collect(_artifacts(tmp_path, "both.json", json.dumps({"attestations": entries})))
    assert [evidence.metadata["attestation_count"] for evidence in report.evidence] == [1]
    assert report.errors == []
    assert "Skipped 1 Statement(s) in" in caplog.text


def test_an_own_statement_next_to_an_unreadable_one_is_an_error(
    tmp_path: Path, bundle: Path
) -> None:
    entries = [_github_entry(_export(bundle, tmp_path, "svr")), {"bundle": {}}]
    report = _collect(_artifacts(tmp_path, "both.json", json.dumps({"attestations": entries})))
    assert report.evidence == []
    assert [error.path.name for error in report.errors] == ["both.json"]


def _control_statuses(artifacts: Path, output: Path) -> dict[str, str]:
    catalog = "src/evidence_collector/controls/data/catalog-ssdf-1.2.yaml"
    arguments = [
        "run",
        *CONTEXT,
        *("--artifacts-dir", str(artifacts)),
        *("--output-dir", str(output)),
        *("--catalog", catalog),
    ]
    CliRunner().invoke(app, arguments)  # not_ready, so the exit code is not 0
    document = json.loads((output / "bundle.json").read_text(encoding="utf-8"))
    return {
        evaluation["control_id"]: evaluation["evaluation_status"]
        for evaluation in document["control_evaluations"]
    }


@pytest.mark.parametrize("signed", [dict, _signed_whole])
def test_an_own_verdict_does_not_satisfy_a_control_on_the_next_run(
    tmp_path: Path, signed: Callable[[dict[str, Any]], dict[str, Any]]
) -> None:
    artifacts = tmp_path / "artifacts"
    shutil.copytree(SAMPLE / "artifacts", artifacts)
    first = _control_statuses(artifacts, tmp_path / "first")
    assert first["SSDF-PW.6"] == "missing"
    verdict = signed(_export(tmp_path / "first" / "bundle.json", tmp_path, "svr"))
    answer = {"attestations": [_github_entry(verdict)]}
    (artifacts / "svr.json").write_text(json.dumps(answer), encoding="utf-8")
    assert _control_statuses(artifacts, tmp_path / "second") == first


def test_a_vsa_of_a_ready_release_does_not_satisfy_a_control_of_another(
    tmp_path: Path, bundle: Path
) -> None:
    artifacts = tmp_path / "artifacts"
    shutil.copytree(SAMPLE / "artifacts", artifacts)
    first = _control_statuses(artifacts, tmp_path / "first")
    assert _export(bundle, artifacts, "vsa")["predicate"]["verificationResult"] == "PASSED"
    assert _control_statuses(artifacts, tmp_path / "second") == first
