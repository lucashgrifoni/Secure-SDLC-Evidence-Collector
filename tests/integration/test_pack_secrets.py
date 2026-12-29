"""Which raw files ``pack`` leaves out because they can quote a secret, and why."""

from __future__ import annotations

import base64
import hashlib
import json
import shutil
import tarfile
from pathlib import Path
from typing import Any

import pytest

from tests.conftest import Cli

_REAL = Path("tests/fixtures/real").resolve()
_SCAN = "it is the report of a secret scan that is not clean, so it can quote a secret"
_RULE = "a rule about secrets found something, so it can quote a secret"
_CASE = "a test case about secrets failed, so it can quote a secret"
_UNKNOWN = "an unknown scanner wrote it and it has results, so it can quote a secret"
_ATTESTATION = "it is an attestation of a type that pack does not know, so it can quote a secret"
_IN_PART = "the collector could not read all of it, so it can quote a secret"


def _release(cli: Cli, tmp_path: Path, *extra: str | Path) -> Path:
    """The bundle of a release whose raw files are in `artifacts`."""
    identity = ["--application", "a", "--repository", "o/r", "--release-id", "1.0"]
    folder = ["--artifacts-dir", tmp_path / "artifacts", "--artifact-root", tmp_path]
    commit = ["--commit-sha", "abcdef1234567890", "--output-dir", tmp_path / "out"]
    code, _, err = cli("run", *identity, *commit, *folder, *extra)
    assert code in (0, 2), err
    return tmp_path / "out" / "bundle.json"


def _pack(cli: Cli, bundle: Path, *options: str | Path) -> dict[str, Any]:
    where = ["--artifact-root", bundle.parents[1], "--output", bundle.with_name("pack.tar")]
    code, out, _ = cli("--json-logs", "pack", bundle, *where, *options)
    assert code == 0, out
    event: dict[str, Any] = json.loads(out)
    return event


def _reasons(cli: Cli, tmp_path: Path, name: str, report: object) -> list[str]:
    """Pack a release whose one raw file is `report`, and say why it was left out."""
    path = tmp_path / "artifacts" / name
    path.parent.mkdir()
    path.write_bytes(report if isinstance(report, bytes) else json.dumps(report).encode())
    return [file["reason"] for file in _pack(cli, _release(cli, tmp_path))["left_out"]]


def _real(capture: str) -> dict[str, Any]:
    report: dict[str, Any] = json.loads((_REAL / capture).read_text("utf-8"))
    return report


def _attested(predicate_type: str, encoding: str = "utf-8") -> dict[str, dict[str, Any]]:
    """An attestation of this type, as each tool that keeps one writes it.

    It has what the readers of the collector ask for, and a report that they do not know of.
    """
    predicate = {
        **{"result": "PASSED", "scanner": {"uri": "s", "result": []}, "purl": "pkg:npm/a@1"},
        **{"buildDefinition": {"buildType": "b"}, "runDetails": {"builder": {"id": "b"}}},
        **{"verifier": {"id": "v"}, "verificationResult": "PASSED", "verifiedLevels": ["L"]},
        **{"resourceUri": "x", "policy": {"uri": "p"}, "timeVerified": "2026-01-01T00:00:00Z"},
        **{"buildType": "b", "builder": {"id": "b"}},
        "report": _real("gitleaks/leak.sarif"),
    }
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": predicate_type,
        "subject": [{"name": "app", "digest": {"sha256": "a" * 64}}],
        "predicate": predicate,
    }
    payload = base64.b64encode(json.dumps(statement).encode(encoding)).decode()
    envelope = {"payloadType": "application/vnd.in-toto+json", "payload": payload, "signatures": []}
    bundle = {
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": {"tlogEntries": []},
        "dsseEnvelope": envelope,
    }
    published = {"version": 1, "envelope": {"statement": payload, "signature": ""}}
    return {
        "statement": statement,
        "envelope": envelope,
        "bundle": bundle,
        "github-api": {"attestations": [{"bundle": bundle, "repository_id": 1}]},
        "npm": {"attestations": [{"predicateType": predicate_type, "bundle": bundle}]},
        "pypi": {"version": 1, "attestation_bundles": [{"attestations": [published]}]},
    }


def _sarif(rule: dict[str, Any], driver: str = "Semgrep OSS", **result: Any) -> dict[str, Any]:
    """A SARIF report whose driver has `rule`, with a result of it unless `results` says other."""
    found = {"ruleId": rule["id"], "message": {"text": "found"}, "level": "note"}
    run = {
        "tool": {"driver": {"name": driver, "rules": [rule]}},
        "results": result.pop("results", [found | result]),
    }
    return {"version": "2.1.0", "runs": [run]}


@pytest.mark.integration
@pytest.mark.parametrize(
    ("capture", "reasons"),
    [
        ("gitleaks/leak.sarif", [_SCAN]),
        ("gitleaks/clean.sarif", []),
        # The collector reads it as a test result, and the failed case has the secret.
        ("gitleaks/leak.junit.xml", [_CASE]),
        ("pytest/junit.xml", []),
        ("gitlab/gl-secret-detection-report.json", [_SCAN]),
        ("gitlab/gl-secret-detection-report-clean.json", []),
        ("trivy/secret.json", [_SCAN]),
        ("semgrep/semgrep.sarif", []),
        ("checkov/checkov.sarif", []),
        ("gitlab/gl-sast-report.json", []),
        # Its names are the titles of advisories: "Insufficiently Protected Credentials
        # in Requests" is a weakness of a package, and no credential of the project.
        ("gitlab/gl-dependency-scanning-report.json", []),
    ],
)
def test_what_real_reports_give(cli: Cli, tmp_path: Path, capture: str, reasons: list[str]) -> None:
    content = (_REAL / capture).read_bytes()

    assert _reasons(cli, tmp_path, Path(capture).name, content) == reasons


@pytest.mark.integration
@pytest.mark.parametrize(
    ("rule", "reasons"),
    [
        ({"id": "python.hardcoded-Password"}, [_RULE]),
        ({"id": "R1", "name": "HardcodedCredentials"}, [_RULE]),
        ({"id": "R1", "properties": {"tags": ["external/cwe/cwe-798"]}}, [_RULE]),
        ({"id": "R1", "properties": {"tags": ["CWE-7980"]}}, []),
        (
            # Checkov puts no tag on it.
            {
                "id": "CKV_AWS_45",
                "shortDescription": {
                    "text": "Ensure no hard-coded secrets exist in lambda environment"
                },
            },
            [_RULE],
        ),
        (
            {
                "id": "CVE-2018-18074",
                "shortDescription": {"text": "Requests sends credentials to another host"},
            },
            [],
        ),
    ],
    ids=["id", "name", "cwe-tag", "other-cwe", "short-description", "advisory"],
)
def test_a_sarif_rule_about_secrets_that_found_something(
    cli: Cli, tmp_path: Path, rule: dict[str, Any], reasons: list[str]
) -> None:
    assert _reasons(cli, tmp_path, "scan.sarif", _sarif(rule)) == reasons


@pytest.mark.integration
def test_a_rule_about_secrets_that_found_nothing_is_no_reason(cli: Cli, tmp_path: Path) -> None:
    """Semgrep lists every rule that ran."""
    report = _sarif({"id": "hardcoded-password"}, results=[])

    assert _reasons(cli, tmp_path, "scan.sarif", report) == []


@pytest.mark.integration
@pytest.mark.parametrize(
    ("check", "status", "title", "reasons"),
    [
        ("DS-0031", "FAIL", "Secrets passed via `build-args` or envs", [_RULE]),
        ("DS-0031", "PASS", "Secrets passed via `build-args` or envs", []),
        ("DS-0002", "FAIL", "Image user should not be 'root'", []),
        # Only the id says that it is about a key in user data.
        ("AWS-0122", "FAIL", "Ensure all data stored in the launch configuration", [_RULE]),
    ],
)
def test_a_trivy_misconfiguration_about_secrets(
    cli: Cli, tmp_path: Path, check: str, status: str, title: str, reasons: list[str]
) -> None:
    checks = [
        {"ID": check, "Title": title, "Severity": "LOW", "Status": status},
        {"ID": "DS-0026", "Title": "No HEALTHCHECK defined", "Severity": "LOW", "Status": "FAIL"},
    ]
    target = {"Target": "Dockerfile", "Class": "config", "Misconfigurations": checks}
    report = {
        **{"SchemaVersion": 2, "ArtifactName": ".", "ArtifactType": "filesystem"},
        "Results": [target],
    }

    assert _reasons(cli, tmp_path, "trivy.json", report) == reasons


@pytest.mark.integration
@pytest.mark.parametrize(
    ("name", "identifier", "reasons"),
    [
        ("Use of hard-coded password", {"type": "semgrep_id", "value": "B105"}, [_RULE]),
        ("B105", {"type": "cwe", "value": "798"}, [_RULE]),
        ("B105", {"type": "CWE", "value": "259"}, [_RULE]),
        ("B602", {"type": "cwe", "value": "78"}, []),
    ],
)
def test_a_gitlab_finding_about_secrets(
    cli: Cli, tmp_path: Path, name: str, identifier: dict[str, str], reasons: list[str]
) -> None:
    report = json.loads((_REAL / "gitlab" / "gl-sast-report.json").read_text("utf-8"))
    finding = report["vulnerabilities"][0]
    finding |= {"name": name, "identifiers": [{**identifier, "name": "x"}]}
    report["vulnerabilities"] = [finding]

    assert _reasons(cli, tmp_path, "gl-sast-report.json", report) == reasons


@pytest.mark.integration
@pytest.mark.parametrize(
    ("scanner", "vendor", "has_findings", "reasons"),
    [
        ("CxOne-SAST", "Checkmarx", True, [_UNKNOWN]),
        ("CxOne-SAST", "Checkmarx", False, []),
        ("semgrep", "Semgrep", True, []),  # semgrep --gitlab-sast
        ("flawfinder", "GitLab", True, []),
    ],
)
def test_a_gitlab_report_of_a_scanner_outside_gitlab(
    cli: Cli, tmp_path: Path, scanner: str, vendor: str, has_findings: bool, reasons: list[str]
) -> None:
    report = _real("gitlab/gl-sast-report.json")
    report["scan"]["scanner"] |= {"id": scanner, "vendor": {"name": vendor}}
    report["vulnerabilities"] = report["vulnerabilities"][: 1 if has_findings else 0]

    assert _reasons(cli, tmp_path, "gl-sast-report.json", report) == reasons


@pytest.mark.integration
def test_an_unknown_scanner_is_left_out_only_with_results(cli: Cli, tmp_path: Path) -> None:
    rule = {"id": "R1"}
    clean, dirty = tmp_path / "clean", tmp_path / "dirty"
    clean.mkdir()
    dirty.mkdir()

    report = _sarif(rule, "Acme Scanner", results=[])
    assert _reasons(cli, clean, "acme.sarif", report) == []
    assert _reasons(cli, dirty, "acme.sarif", _sarif(rule, "Acme Scanner")) == [_UNKNOWN]


@pytest.mark.integration
@pytest.mark.parametrize("name", ["scan.report.jsonl", "scan.garak.jsonl", "garak.json"])
@pytest.mark.parametrize("findings", [1, 2])
def test_results_of_another_tool_in_a_file_named_like_a_garak_report(
    cli: Cli, tmp_path: Path, name: str, findings: int
) -> None:
    finding = {"SourceName": "trufflehog - git", "DetectorName": "Github", "Raw": "x"}
    lines = f"{json.dumps(finding)}\n" * findings

    assert _reasons(cli, tmp_path, name, lines.encode()) == [_UNKNOWN]


@pytest.mark.integration
@pytest.mark.parametrize("report", sorted((_REAL / "garak").glob("*.report.jsonl")))
def test_a_report_that_garak_wrote_is_packed(cli: Cli, tmp_path: Path, report: Path) -> None:
    assert _reasons(cli, tmp_path, report.name, report.read_bytes()) == []


@pytest.mark.integration
@pytest.mark.parametrize("shape", sorted(_attested("x")))
@pytest.mark.parametrize(
    ("predicate_type", "reasons"),
    [("https://slsa.dev/provenance/v1", []), ("https://example.com/scan/v1", [_ATTESTATION])],
)
def test_each_shape_of_an_attestation(
    cli: Cli, tmp_path: Path, shape: str, predicate_type: str, reasons: list[str]
) -> None:
    assert _reasons(cli, tmp_path, "a.json", _attested(predicate_type)[shape]) == reasons


@pytest.mark.integration
@pytest.mark.parametrize(
    "predicate_type",
    [
        "https://slsa.dev/provenance/v0.2",
        "https://slsa.dev/verification_summary/v1",
        "https://in-toto.io/attestation/release/v0.1",
        "https://in-toto.io/attestation/svr/v0.2",
        "https://in-toto.io/attestation/test-result/v0.1",
        "https://in-toto.io/attestation/vulns/v0.2",
        "https://spdx.dev/Document/v2.3",
        "https://cyclonedx.org/bom",
        "https://openvex.dev/ns/v0.2.0",
        "https://docs.pypi.org/attestations/publish/v1",
        "https://github.com/npm/attestation/tree/main/specs/publish/v0.1",
    ],
)
def test_an_attestation_that_is_not_made_for_reports_is_packed(
    cli: Cli, tmp_path: Path, predicate_type: str
) -> None:
    """Also when the API of GitHub gave it, whose record names a list of types."""
    alone, together = tmp_path / "alone", tmp_path / "together"
    alone.mkdir()
    together.mkdir()

    assert _reasons(cli, alone, "a.json", _attested(predicate_type)["bundle"]) == []
    assert _reasons(cli, together, "a.json", _attested(predicate_type)["github-api"]) == []


@pytest.mark.integration
@pytest.mark.parametrize(
    "predicate_type",
    [
        "https://cosign.sigstore.dev/attestation/v1",  # cosign attest --type custom
        "https://cosign.sigstore.dev/attestation/vuln/v1",  # cosign attest --type vuln
        "https://witness.testifysec.com/attestation-collection/v0.1",
        "https://docs.oasis-open.org/sarif/sarif/v2.1.0",
        "https://in-toto.io/Link/v0.3",
    ],
)
def test_an_attestation_that_can_have_any_report_is_left_out(
    cli: Cli, tmp_path: Path, predicate_type: str
) -> None:
    assert _reasons(cli, tmp_path, "a.json", _attested(predicate_type)["bundle"]) == [_ATTESTATION]


@pytest.mark.integration
@pytest.mark.parametrize("name", ["a.jsonl", "a.json"])
def test_one_unknown_attestation_leaves_the_whole_file_out(
    cli: Cli, tmp_path: Path, name: str
) -> None:
    """`gh attestation download` writes one line for each, and the API of GitHub one list."""
    types = ("https://slsa.dev/provenance/v1", "https://example.com/scan/v1")
    bundles = [_attested(predicate_type)["bundle"] for predicate_type in types]
    lines = "\n".join(map(json.dumps, bundles))
    answer = json.dumps({"attestations": [{"bundle": bundle} for bundle in bundles]})
    content = lines if name == "a.jsonl" else answer

    assert _reasons(cli, tmp_path, name, content.encode()) == [_ATTESTATION]


@pytest.mark.integration
@pytest.mark.parametrize(
    "other",
    [
        json.dumps(_real("gitleaks/leak.sarif")),
        json.dumps(_attested("https://example.com/scan/v1")["bundle"])[:-9],
        "Using payload from: scan.json",
    ],
    ids=["report", "cut", "message"],
)
def test_a_line_that_is_no_attestation_leaves_the_whole_file_out(
    cli: Cli, tmp_path: Path, other: str
) -> None:
    lines = f"{json.dumps(_attested('https://slsa.dev/provenance/v1')['bundle'])}\n{other}\n"

    assert _reasons(cli, tmp_path, "a.jsonl", lines.encode()) == [_IN_PART]


@pytest.mark.integration
def test_a_garak_report_with_a_cut_line_is_left_out(cli: Cli, tmp_path: Path) -> None:
    report = min((_REAL / "garak").glob("*.report.jsonl"))
    content = report.read_bytes().rstrip() + b'\n{"entry_type": "attem'

    assert _reasons(cli, tmp_path, report.name, content) == [_IN_PART]


@pytest.mark.integration
def test_a_file_that_was_missing_for_a_while_was_still_read_in_full(
    cli: Cli, tmp_path: Path
) -> None:
    """`evaluate --verify-artifacts` names it in `collection_errors` for another reason."""
    junit, evidence = tmp_path / "artifacts" / "junit.xml", tmp_path / "evidence.json"
    junit.parent.mkdir()
    junit.write_text('<testsuite name="s"><testcase name="t"/></testsuite>')
    identity = ["--release-id", "1.0", "--commit-sha", "abcdef1234567890"]
    where = ["--artifacts-dir", junit.parent, "--artifact-root", tmp_path]
    cli("collect", *identity, *where, "--output", evidence)
    names = ["--application", "a", "--repository", "o/r", "--output-dir", tmp_path / "out"]
    check = ["--verify-artifacts", "--artifact-root", tmp_path]
    moved = junit.rename(tmp_path / "junit.xml")
    cli("evaluate", "--evidence", evidence, *identity, *names, *check)
    moved.rename(junit)

    bundle = tmp_path / "out" / "bundle.json"
    [error] = json.loads(bundle.read_text(encoding="utf-8"))["collection_errors"]
    assert error["path"] == "artifacts/junit.xml"
    assert _pack(cli, bundle)["left_out"] == []


@pytest.mark.integration
@pytest.mark.parametrize(
    ("before", "encoding"),
    [("Using payload from: scan.json\n", "utf-8"), ("", "utf-16")],
    ids=["messages", "utf-16"],
)
def test_an_unknown_attestation_in_each_file_that_the_collector_reads(
    cli: Cli, tmp_path: Path, before: str, encoding: str
) -> None:
    """cosign 2 can write messages before the JSON, and signs a statement in UTF-16 as it is."""
    text = before + json.dumps(_attested("https://example.com/scan/v1", encoding)["envelope"])

    assert _reasons(cli, tmp_path, "a.json", text.encode()) == [_ATTESTATION]


@pytest.mark.integration
def test_a_suppressed_secret_is_still_quoted(cli: Cli, tmp_path: Path) -> None:
    """The scan passes, because an accepted result is not an open one."""
    report = _sarif({"id": "aws-key"}, "gitleaks", suppressions=[{"kind": "inSource"}])

    assert _reasons(cli, tmp_path, "gitleaks.sarif", report) == [_SCAN]


@pytest.mark.integration
def test_a_secret_scan_that_did_not_finish_is_left_out(cli: Cli, tmp_path: Path) -> None:
    """It lists no result, and that does not say that it saw no secret."""
    report = _sarif({"id": "aws-key"}, "gitleaks", results=[])
    report["runs"][0]["invocations"] = [{"executionSuccessful": False}]

    assert _reasons(cli, tmp_path, "gitleaks.sarif", report) == [_SCAN]


@pytest.mark.integration
def test_one_scan_with_a_secret_leaves_the_whole_file_out(cli: Cli, tmp_path: Path) -> None:
    report = _sarif({"id": "sql-injection"})
    report["runs"] += _sarif({"id": "aws-key"}, "gitleaks")["runs"]

    assert _reasons(cli, tmp_path, "merged.sarif", report) == [_SCAN]


@pytest.mark.integration
def test_no_byte_of_a_file_left_out_is_in_the_archive(cli: Cli, tmp_path: Path) -> None:
    quoted = "NOT-A-REAL-SECRET-8f1c"
    (tmp_path / "artifacts").mkdir()
    leak = tmp_path / "artifacts" / "gitleaks[red].sarif"
    leak.write_text(json.dumps(_sarif({"id": "aws-key"}, "gitleaks", message={"text": quoted})))
    shutil.copy(_REAL / "semgrep" / "semgrep.sarif", tmp_path / "artifacts")
    bundle = _release(cli, tmp_path)
    where = ["--artifact-root", tmp_path, "--output", bundle.with_name("pack.tar")]

    code, out, err = cli("pack", bundle, *where)

    assert code == 0
    assert f"left out · artifacts/gitleaks[red].sarif: {_SCAN}" in err
    assert "--include" in err
    # The bundle, its two reports and one raw file.
    assert "pack · 4 files" in err
    assert "Packed as they were collected: 1 file(s)" in err
    archive = bundle.with_name("pack.tar").read_bytes()
    assert quoted not in out + err
    assert quoted.encode() not in archive

    with tarfile.open(bundle.with_name("pack.tar")) as tar:
        assert "release-evidence/raw/artifacts/semgrep.sarif" in tar.getnames()
        manifest = tar.extractfile("release-evidence/pack.json")
        assert manifest
        content = leak.read_bytes()
        assert json.load(manifest)["left_out"] == [
            {
                "path": "artifacts/gitleaks[red].sarif",
                "sha256": hashlib.sha256(content).hexdigest(),
                "size": len(content),
                "reason": _SCAN,
            }
        ]


@pytest.mark.integration
def test_include_packs_the_named_file_and_keeps_the_reason(cli: Cli, tmp_path: Path) -> None:
    (tmp_path / "artifacts").mkdir()
    for number in ("1", "2"):
        path = tmp_path / "artifacts" / f"gitleaks-{number}.sarif"
        path.write_text(json.dumps(_sarif({"id": f"aws-key-{number}"}, "gitleaks")))
    bundle = _release(cli, tmp_path)

    event = _pack(cli, bundle, "--include", "artifacts/gitleaks-1.sarif")

    assert event["included"] == [{"path": "artifacts/gitleaks-1.sarif", "reason": _SCAN}]
    assert [file["path"] for file in event["left_out"]] == ["artifacts/gitleaks-2.sarif"]
    with tarfile.open(bundle.with_name("pack.tar")) as tar:
        names = tar.getnames()
        manifest = tar.extractfile("release-evidence/pack.json")
        assert manifest
        assert json.load(manifest)["included"] == event["included"]
    assert "release-evidence/raw/artifacts/gitleaks-1.sarif" in names
    assert "release-evidence/raw/artifacts/gitleaks-2.sarif" not in names

    paths = [f"artifacts/gitleaks-{number}.sarif" for number in ("1", "2")]
    event = _pack(cli, bundle, *(f"--include={path}" for path in paths))
    assert ([file["path"] for file in event["included"]], event["left_out"]) == (paths, [])


@pytest.mark.integration
def test_a_file_that_was_included_is_named_on_stderr(cli: Cli, tmp_path: Path) -> None:
    (tmp_path / "artifacts").mkdir()
    shutil.copy(_REAL / "gitleaks" / "leak.sarif", tmp_path / "artifacts" / "leak[red].sarif")
    bundle = _release(cli, tmp_path)
    where = ["--artifact-root", tmp_path, "--output", bundle.with_name("pack.tar")]

    code, _, err = cli("pack", bundle, *where, "--include", "artifacts/leak[red].sarif")

    assert code == 0
    assert f"included · artifacts/leak[red].sarif: {_SCAN}" in err


@pytest.mark.integration
def test_a_pack_with_no_raw_file_has_no_warning(cli: Cli, tmp_path: Path) -> None:
    (tmp_path / "artifacts").mkdir()
    shutil.copy(_REAL / "gitleaks" / "leak.sarif", tmp_path / "artifacts")

    event = _pack(cli, _release(cli, tmp_path))

    assert (event["files"], len(event["left_out"])) == (3, 1)
    assert "warnings" not in event


@pytest.mark.integration
def test_include_takes_only_the_path_of_a_file_in_the_bundle(cli: Cli, tmp_path: Path) -> None:
    (tmp_path / "artifacts").mkdir()
    shutil.copy(_REAL / "gitleaks" / "leak.sarif", tmp_path / "artifacts")
    bundle = _release(cli, tmp_path)
    where = ["--artifact-root", tmp_path, "--output", bundle.with_name("pack.tar")]

    code, out, err = cli("pack", bundle, *where, "--include", "leak.sarif")

    assert (code, out) == (3, "")
    assert "--include leak.sarif is not the path of a file in the bundle" in err
    assert not bundle.with_name("pack.tar").exists()


def _known_and(other: dict[str, Any]) -> bytes:
    """A provenance and this document, on one line each."""
    provenance = _attested("https://slsa.dev/provenance/v1")["bundle"]
    return f"{json.dumps(provenance)}\n{json.dumps(other)}\n".encode()


def _old(tmp_path: Path, bundle: dict[str, Any]) -> Path:
    """This bundle in a folder of its own, away from the reports of the run."""
    path = tmp_path / "old" / "bundle.json"
    path.parent.mkdir()
    path.write_text(json.dumps(bundle), encoding="utf-8")
    return path


@pytest.mark.integration
@pytest.mark.parametrize(
    ("name", "content", "reason"),
    [
        ("a.sarif", _sarif({"id": "R1"}, driver="Acme Scan"), _UNKNOWN),
        (
            "a.sarif",
            {
                "runs": [
                    *_real("semgrep/semgrep.sarif")["runs"],
                    *_real("gitleaks/leak.sarif")["runs"],
                ]
            },
            _SCAN,
        ),
        ("a.jsonl", _known_and(_attested("https://example.com/scan/v1")["bundle"]), _ATTESTATION),
        ("a.jsonl", _known_and(_real("gitleaks/leak.sarif")), _IN_PART),
    ],
    ids=["scanner", "second run", "second attestation", "line"],
)
def test_a_bundle_that_says_less_about_a_file(
    cli: Cli, tmp_path: Path, name: str, content: dict[str, Any] | bytes, reason: str
) -> None:
    """2.5.1 read the first run of a SARIF file. Up to 4.3.0 no error named a line."""
    path = tmp_path / "artifacts" / name
    path.parent.mkdir()
    path.write_bytes(content if isinstance(content, bytes) else json.dumps(content).encode())
    bundle = json.loads(_release(cli, tmp_path).read_text("utf-8"))
    first = ("sast_scan", "artifact_attestation")
    bundle["evidence"] = [e for e in bundle["evidence"] if e["evidence_type"] in first]
    bundle["evidence"][0].pop("classification", None)
    bundle.pop("collection_errors", None)

    assert [f["reason"] for f in _pack(cli, _old(tmp_path, bundle))["left_out"]] == [reason]


@pytest.mark.integration
def test_a_report_that_the_bundle_has_as_a_secret_scan_is_left_out(
    cli: Cli, tmp_path: Path
) -> None:
    """Python code can say which type a SARIF report has."""
    report = tmp_path / "artifacts" / "a.sarif"
    report.parent.mkdir()
    report.write_text(json.dumps(_sarif({"id": "R1"})), encoding="utf-8")
    bundle = json.loads(_release(cli, tmp_path).read_text("utf-8"))
    bundle["evidence"][0]["evidence_type"] = "secrets_scan"

    assert [f["reason"] for f in _pack(cli, _old(tmp_path, bundle))["left_out"]] == [_SCAN]


@pytest.mark.integration
def test_a_file_that_this_version_does_not_read_is_left_out(cli: Cli, tmp_path: Path) -> None:
    """Up to 4.3.6 `run` recorded the JSON of Bandit as a clean report of OSV-Scanner."""
    report = tmp_path / "artifacts" / "a.json"
    report.parent.mkdir()
    report.write_text(json.dumps({"results": [{"packages": []}]}), encoding="utf-8")
    bundle = json.loads(_release(cli, tmp_path).read_text("utf-8"))
    shutil.copy(_REAL / "bandit" / "bandit.json", report)
    digest = hashlib.sha256(report.read_bytes()).hexdigest()
    bundle["evidence"][0]["raw"]["integrity_hash"] = f"sha256:{digest}"

    assert [f["reason"] for f in _pack(cli, _old(tmp_path, bundle))["left_out"]] == [_IN_PART]


@pytest.mark.integration
def test_what_the_run_said_about_a_file_is_not_said_again(
    cli: Cli, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    path = tmp_path / "artifacts" / "a.json"
    path.parent.mkdir()
    path.write_text(json.dumps(_attested("https://example.com/scan/v1")["bundle"]))
    bundle = _release(cli, tmp_path)
    assert "as a generic attestation" in caplog.text
    caplog.clear()

    code, _, _ = cli("pack", bundle, "--artifact-root", tmp_path, "-o", tmp_path / "a.tar")

    assert (code, caplog.text) == (0, "")
    _release(cli, tmp_path)
    assert "as a generic attestation" in caplog.text


@pytest.mark.integration
@pytest.mark.parametrize("evidence_type", ["secrets_scan", "generic_attestation"])
def test_the_statement_of_a_reviewer_is_packed(
    cli: Cli, tmp_path: Path, sample_release_root: Path, evidence_type: str
) -> None:
    """It is no report, also when it is about a secret scan."""
    source = (sample_release_root / "attestations" / "threat_model.yaml").read_text("utf-8")
    (tmp_path / "attestations").mkdir()
    (tmp_path / "artifacts").mkdir()
    statement = tmp_path / "attestations" / "statement.yaml"
    statement.write_text(source.replace("threat_model", evidence_type), encoding="utf-8")
    bundle = _release(cli, tmp_path, "--attestations-dir", statement.parent)

    event = _pack(cli, bundle)

    assert (event["files"], event["left_out"]) == (4, [])
