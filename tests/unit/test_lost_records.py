"""A record a file holds is either collected or named in `collection_errors`."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest

from evidence_collector.collectors.local import LocalArtifactCollector, LocalCollectionReport
from evidence_collector.domain.models import ReleaseContext

PROVENANCE = "https://slsa.dev/provenance/v1"
RELEASE = "https://in-toto.io/attestation/release/v0.1"
TEST_RESULT = "https://in-toto.io/attestation/test-result/v0.1"


def _statement(subject: str, predicate_type: str, predicate: dict[str, Any]) -> dict[str, Any]:
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": predicate_type,
        "subject": [{"name": subject, "digest": {"sha256": "a" * 64}}],
        "predicate": predicate,
    }


def _provenance(subject: str, **override: Any) -> dict[str, Any]:
    predicate = {
        "buildDefinition": {"buildType": "https://example.com/build"},
        "runDetails": {"builder": {"id": "https://example.com/builder"}},
        **override,
    }
    return _statement(subject, PROVENANCE, predicate)


def _dsse(payload: str) -> dict[str, Any]:
    return {"payloadType": "application/vnd.in-toto+json", "payload": payload, "signatures": []}


def _collect(tmp_path: Path, lines: list[str], name: str = "att.jsonl") -> LocalCollectionReport:
    directory = tmp_path / "artifacts"
    directory.mkdir()
    (directory / name).write_text("\n".join(lines), encoding="utf-8", newline="\n")
    release = ReleaseContext(release_id="1.0.0", commit_sha="abc123def4567890")
    return LocalArtifactCollector(
        release, artifacts_dirs=[directory], artifact_root=directory
    ).collect()


def _subjects(report: LocalCollectionReport) -> list[str]:
    return [evidence.subject_ref for evidence in report.evidence]


def test_a_cut_line_between_two_attestations_is_reported(tmp_path: Path) -> None:
    lines = [json.dumps(_provenance(name)) for name in ("a.whl", "b.whl", "c.whl")]
    lines[1] = lines[1][:150]
    report = _collect(tmp_path, lines)
    assert _subjects(report) == ["a.whl", "c.whl"]
    assert [(str(error.path), error.reason) for error in report.errors] == [
        ("att.jsonl", "1 of 3 lines could not be read as JSON records (line 2)")
    ]


def test_a_file_read_by_two_parsers_reports_the_cut_line_once(tmp_path: Path) -> None:
    release = _statement("pkg", RELEASE, {"purl": "pkg:pypi/pkg@1"})
    test_result = _statement("pkg", TEST_RESULT, {"result": "PASSED"})
    lines = [json.dumps(item) for item in (_provenance("a.whl"), release, test_result)]
    report = _collect(tmp_path, [*lines, "{"])
    assert len(report.evidence) == 3
    assert [error.reason for error in report.errors] == [
        "1 of 4 lines could not be read as JSON records (line 4)"
    ]


@pytest.mark.parametrize(
    ("incomplete", "reason"),
    [
        (
            _provenance("b.whl", runDetails={}),
            "Provenance att.jsonl is missing required field 'builder.id' or 'buildType' "
            "in 1 of 2 record(s).",
        ),
        (
            _statement("b.whl", RELEASE, {}),
            "Release attestation att.jsonl is missing required field 'purl' in 1 of 2 record(s).",
        ),
    ],
    ids=["provenance", "release"],
)
def test_an_attestation_without_a_required_field_is_reported(
    tmp_path: Path, incomplete: dict[str, Any], reason: str
) -> None:
    complete = (
        _provenance("a.whl")
        if incomplete["predicateType"] == PROVENANCE
        else _statement("a.whl", RELEASE, {"purl": "pkg:pypi/a@1"})
    )
    report = _collect(tmp_path, [json.dumps(complete), json.dumps(incomplete)])
    assert _subjects(report) == ["a.whl"]
    assert [error.reason for error in report.errors] == [reason]


def test_records_that_hold_no_statement_are_reported(tmp_path: Path) -> None:
    unreadable_payload = _dsse("not base64")
    not_a_statement = _dsse(base64.b64encode(b'{"hello": 1}').decode())
    lines = [_provenance("a.whl"), {"hello": 1}, unreadable_payload, not_a_statement]
    report = _collect(tmp_path, [json.dumps(line) for line in lines])
    assert _subjects(report) == ["a.whl"]
    assert [error.reason for error in report.errors] == [
        "3 of 4 records hold no in-toto Statement that could be read"
    ]


@pytest.mark.parametrize("separator", ["\u2028", "\u2029", "\x85"])
def test_a_line_separator_inside_a_string_does_not_split_the_record(
    tmp_path: Path, separator: str
) -> None:
    # JSON Lines are separated by \n only. These characters are legal inside a
    # JSON string, and splitting on them turned one good record into two bad ones.
    subject = f"a{separator}b.whl"
    record = json.dumps(_provenance(subject), ensure_ascii=False)
    report = _collect(tmp_path, [record, json.dumps(_provenance("c.whl"))])
    assert _subjects(report) == [subject, "c.whl"]
    assert report.errors == []


@pytest.mark.parametrize("newline", ["\n", "\r\n", "\r"], ids=["lf", "crlf", "cr"])
def test_every_newline_style_separates_records(tmp_path: Path, newline: str) -> None:
    directory = tmp_path / "artifacts"
    directory.mkdir()
    lines = [json.dumps(_provenance(name)) for name in ("a.whl", "b.whl")]
    (directory / "att.jsonl").write_bytes((newline.join(lines) + newline).encode())
    release = ReleaseContext(release_id="1.0.0", commit_sha="abc123def4567890")
    report = LocalArtifactCollector(release, artifacts_dirs=[directory]).collect()
    assert _subjects(report) == ["a.whl", "b.whl"]
    assert report.errors == []


def test_a_registry_attestation_that_cannot_be_decoded_is_reported(tmp_path: Path) -> None:
    good = base64.b64encode(json.dumps(_provenance("a.whl")).encode()).decode()
    attestations = [
        {"version": 1, "envelope": {"statement": payload, "signature": "x"}}
        for payload in (good, "not base64")
    ]
    document = {"version": 1, "attestation_bundles": [{"attestations": attestations}]}
    report = _collect(tmp_path, [json.dumps(document)], name="pypi.json")
    assert [evidence.metadata["attestation_count"] for evidence in report.evidence] == [1]
    assert [error.reason for error in report.errors] == [
        "1 of 2 attestations hold no in-toto Statement that could be read"
    ]


def test_a_complete_file_reports_nothing(tmp_path: Path) -> None:
    signed = _dsse(base64.b64encode(json.dumps(_provenance("b.whl")).encode()).decode())
    report = _collect(tmp_path, [json.dumps(_provenance("a.whl")), "", json.dumps(signed)])
    assert _subjects(report) == ["a.whl", "b.whl"]
    assert report.errors == []
