"""A long name in a tool's file shortens a field; it does not cost the evidence."""

from __future__ import annotations

import dataclasses
import inspect
import json
import types
import typing
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from evidence_collector import normalizers
from evidence_collector.collectors.local import LocalArtifactCollector
from evidence_collector.domain.models import NormalizedEvidence, ReleaseContext
from evidence_collector.parsers._common import ParsedArtifact

LONG = "n" * 5000
ARTIFACT = ParsedArtifact(
    path=Path("report.json"),
    content_type="application/json",
    size_bytes=1,
    integrity_hash="sha256:" + "a" * 64,
)
#: Fields that pick a branch, so any text will not do.
CHOICES: dict[str, Any] = {
    "scan_type": "sast",
    "kind": "sca",
    "evidence_type": "threat_model",
    "subject_type": "release",
    "status": "completed",
    "confidence": "high",
}
#: Texts a parser picks from a fixed list, so they are never long.
FIXED: dict[str, dict[str, Any]] = {
    "normalize_osv": {"tool_name": "osv-scanner"},
    "normalize_registry_attestation": {"registry": "pypi"},
}
FROM_FILES = {
    name: function
    for name, function in inspect.getmembers(normalizers, inspect.isfunction)
    if name.startswith("normalize_") and "parsed" in inspect.signature(function).parameters
}


def _filled(annotation: Any, name: str = "") -> Any:
    """A value of the annotated type, with every text in it far too long."""
    if annotation is ParsedArtifact:
        return ARTIFACT
    if dataclasses.is_dataclass(annotation):
        hints = typing.get_type_hints(annotation)
        fields = {f.name: _filled(hints[f.name], f.name) for f in dataclasses.fields(annotation)}
        return typing.cast(Any, annotation)(**fields)
    if name in CHOICES and annotation is not int:
        return CHOICES[name]
    origin = typing.get_origin(annotation)
    arguments = typing.get_args(annotation)
    if origin in (typing.Union, types.UnionType):
        return _filled(next(item for item in arguments if item is not type(None)), name)
    if origin is list:
        return [_filled(arguments[0])]
    if origin is tuple:
        return tuple(_filled(item) for item in arguments if item is not Ellipsis)
    if origin is typing.Literal:
        return arguments[0]
    if origin is dict:
        return {"high": _filled(arguments[1])}
    return {str: LONG, int: 1, float: 1.0, bool: True}.get(annotation)


def test_every_file_normalizer_is_covered() -> None:
    assert len(FROM_FILES) >= 19


@pytest.mark.parametrize("name", sorted(FROM_FILES))
def test_a_normalizer_accepts_any_length(name: str, sample_release: ReleaseContext) -> None:
    function: Callable[..., Any] = FROM_FILES[name]
    parsed = _filled(typing.get_type_hints(function)["parsed"])
    result = function(dataclasses.replace(parsed, **FIXED.get(name, {})), sample_release)
    evidence = result if isinstance(result, list) else [result]
    assert evidence
    assert all(isinstance(item, NormalizedEvidence) for item in evidence)


def _collect(tmp_path: Path, name: str, content: str) -> list[NormalizedEvidence]:
    directory = tmp_path / "in"
    directory.mkdir()
    (directory / name).write_text(content, encoding="utf-8")
    release = ReleaseContext(release_id="1.0.0", commit_sha="abc123def4567890")
    report = LocalArtifactCollector(
        release,
        artifacts_dirs=[directory],
    ).collect()
    assert report.errors == []
    return report.evidence


def test_a_long_suite_name_keeps_the_test_result(tmp_path: Path) -> None:
    suite = "com.example.payments." * 6 + "RefundIntegrationTest"
    xml = f'<testsuite name="{suite}" tests="1"><testcase name="t"/></testsuite>'
    (evidence,) = _collect(tmp_path, "junit.xml", xml)
    assert evidence.status.value == "passed"
    assert evidence.producer == suite[:100]
    assert evidence.metadata["full_values"] == {"producer": suite}


def test_a_long_driver_name_does_not_take_the_other_runs_with_it(tmp_path: Path) -> None:
    def run(name: str) -> dict[str, Any]:
        return {"tool": {"driver": {"name": name, "version": "v" * 70}}, "results": []}

    name = "semgrep " + "x" * 120
    document = {"version": "2.1.0", "runs": [run(name), run("gitleaks")]}
    first, second = _collect(tmp_path, "scan.sarif", json.dumps(document))
    assert (first.evidence_type.value, first.producer) == ("sast_scan", name[:100])
    assert first.metadata["full_values"] == {"producer": name, "version": "v" * 70}
    assert second.evidence_type.value == "secrets_scan"


def test_a_value_that_fits_leaves_no_trace(tmp_path: Path) -> None:
    xml = '<testsuite name="' + "s" * 100 + '" tests="1"><testcase name="t"/></testsuite>'
    (evidence,) = _collect(tmp_path, "junit.xml", xml)
    assert evidence.producer == "s" * 100
    assert "full_values" not in evidence.metadata


@pytest.mark.parametrize("before", ["", " " * 200])
@pytest.mark.parametrize("after", ["", "\n" * 200])
def test_blanks_around_a_value_are_not_part_of_its_length(
    tmp_path: Path, before: str, after: str
) -> None:
    """The model drops them before it measures, so these values always fitted."""
    name = f"{before}semgrep{after}"
    document = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": name}}, "results": []}]}
    (evidence,) = _collect(tmp_path, "scan.sarif", json.dumps(document))
    assert evidence.producer == "semgrep"
    assert evidence.summary == f"{name} reported 0 findings (high/critical=0)".strip()
    assert "full_values" not in evidence.metadata


@pytest.mark.parametrize(
    ("own", "kept"), [(None, {}), ("mine", {}), ({"team": "security"}, {"team": "security"})]
)
def test_a_long_attestation_summary_is_marked_as_cut(
    tmp_path: Path, own: Any, kept: dict[str, str]
) -> None:
    """`own` is what the author already keeps under the same metadata key."""
    directory = tmp_path / "att"
    directory.mkdir()
    attestation = {
        "evidence_type": "threat_model",
        "producer": "security-team",
        "subject_ref": "payments-api",
        "summary": "reviewed " * 200,
        "metadata": {} if own is None else {"full_values": own},
    }
    (directory / "tm.json").write_text(json.dumps(attestation), encoding="utf-8")
    release = ReleaseContext(release_id="1.0.0", commit_sha="abc123def4567890")
    report = LocalArtifactCollector(release, attestations_dirs=[directory]).collect()
    assert report.errors == []
    (evidence,) = report.evidence
    assert evidence.summary is not None
    assert len(evidence.summary) == 1000
    assert evidence.summary.endswith("… (truncated)")
    assert evidence.metadata["full_values"] == {**kept, "summary": "reviewed " * 200}


def test_a_long_workflow_name_does_not_end_the_run(sample_release: ReleaseContext) -> None:
    name = "CI / Build, test, lint and publish the container images to GHCR and ECR"
    payload = {"run_id": 7, "workflow_name": name, "conclusion": "success"}
    evidence = normalizers.normalize_workflow_run(payload, sample_release)
    assert evidence.source.version == name[:60]
    assert evidence.metadata["workflow_name"] == name


@pytest.mark.parametrize(("name", "version"), [(None, None), ("", ""), (2026, "2026")])
def test_an_unusual_workflow_name_is_kept(
    sample_release: ReleaseContext, name: Any, version: str | None
) -> None:
    payload = {"run_id": 7, "workflow_name": name, "conclusion": "success"}
    evidence = normalizers.normalize_workflow_run(payload, sample_release)
    assert evidence.source.version == version
