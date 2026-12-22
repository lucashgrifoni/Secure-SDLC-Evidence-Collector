"""A file that cannot be used is described in words its owner can act on."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from evidence_collector.collectors.local import LocalArtifactCollector, LocalCollectionReport
from evidence_collector.domain.models import ReleaseContext
from evidence_collector.parsers import parse_junit
from evidence_collector.parsers._common import ParseError

SARIF = '{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"semgrep"}},"results":[]}]}'
UTF16 = (
    "{name} is UTF-16, which `>` writes in Windows PowerShell. Save it as UTF-8, for example "
    "with `| Out-File -Encoding utf8`."
)


def _collect(
    tmp_path: Path, name: str, content: bytes, kind: str = "artifacts"
) -> LocalCollectionReport:
    directory = tmp_path / kind
    directory.mkdir()
    (directory / name).write_bytes(content)
    release = ReleaseContext(release_id="1.0.0", commit_sha="abc123def4567890")
    folder = {f"{kind}_dirs": [directory]}
    return LocalArtifactCollector(release, artifact_root=directory, **folder).collect()


@pytest.mark.parametrize(
    ("kind", "name", "text"),
    [
        ("artifacts", "scan.sarif", SARIF),
        ("artifacts", "report.json", '{"a": 1}'),
        ("artifacts", "run.garak.jsonl", '{"entry_type": "init"}'),
        ("artifacts", "att.jsonl", '{"a": 1}'),
        ("artifacts", "note.yaml", "a: 1"),
        ("attestations", "tm.yaml", "evidence_type: threat_model"),
        ("exceptions", "exc.yaml", "exception_id: E-1"),
    ],
)
@pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16-be"])
def test_a_utf16_file_says_how_to_save_it(
    tmp_path: Path, kind: str, name: str, text: str, encoding: str
) -> None:
    content = ("\ufeff" + text).encode(encoding)
    report = _collect(tmp_path, name, content, kind)
    assert (report.evidence, report.exceptions, report.ignored) == ([], [], [])
    assert [error.reason for error in report.errors] == ["File " + UTF16.format(name=name)]


def test_another_wrong_encoding_still_gives_the_byte(tmp_path: Path) -> None:
    report = _collect(tmp_path, "scan.sarif", SARIF.replace("semgrep", "sémgrep").encode("latin-1"))
    (error,) = report.errors
    assert error.reason.startswith("Invalid text encoding in scan.sarif: ")
    assert "byte 0xe9" in error.reason


@pytest.mark.parametrize(
    ("kind", "name", "document"),
    [
        ("artifacts", "scan.sarif", '{"runs": [%s]}'),
        ("artifacts", "report.json", '{"a": %s}'),
        ("attestations", "tm.yaml", "a: %s"),
    ],
)
def test_a_number_too_long_to_read_gives_no_interpreter_advice(
    tmp_path: Path, kind: str, name: str, document: str
) -> None:
    report = _collect(tmp_path, name, (document % ("9" * 5000)).encode(), kind)
    (error,) = report.errors
    assert "Exceeds the limit (4300 digits)" in error.reason
    assert error.reason.endswith("value has 5000 digits")


@pytest.mark.parametrize(
    "xml",
    [
        '<project xmlns="http://maven.apache.org/POM/4.0.0"/>',
        '<?xml version="1.0"?><coverage line-rate="1"/>',
    ],
    ids=["pom", "cobertura"],
)
def test_xml_that_is_not_a_test_report_is_ignored(tmp_path: Path, xml: str) -> None:
    report = _collect(tmp_path, "other.xml", xml.encode())
    assert (report.evidence, report.errors) == ([], [])
    assert [path.name for path in report.ignored] == ["other.xml"]


@pytest.mark.parametrize(
    "xml",
    [
        "<testsuite",
        "",
        "<testsuites/>",
        '<testsuites xmlns="urn:x"><testsuite tests="1"/></testsuites>',
        '<!DOCTYPE t [<!ENTITY a "b">]><coverage>&a;</coverage>',
    ],
    ids=["cut", "empty", "no-suites", "namespaced-report", "entity"],
)
def test_a_test_report_that_cannot_be_read_is_still_an_error(tmp_path: Path, xml: str) -> None:
    report = _collect(tmp_path, "junit.xml", xml.encode())
    assert (report.evidence, report.ignored) == ([], [])
    assert len(report.errors) == 1


def test_parse_junit_still_raises_parse_error_for_another_root(tmp_path: Path) -> None:
    path = tmp_path / "pom.xml"
    path.write_text("<project/>", encoding="utf-8")
    with pytest.raises(ParseError, match="Unexpected JUnit root element <project>"):
        parse_junit(path)


def test_a_json_document_of_another_format_is_still_ignored(tmp_path: Path) -> None:
    report = _collect(tmp_path, "list.json", json.dumps([1, 2]).encode())
    assert (report.evidence, report.errors, len(report.ignored)) == ([], [], 1)
