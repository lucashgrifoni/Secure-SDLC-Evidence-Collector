"""Which finding makes ``pack`` leave a report out, by what the report says of its rule."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest

from evidence_collector.application.secret_exposure import reason_to_leave_out

_LEAK = "Insufficiently Protected Credentials in Requests"


def _is_left_out(report: dict[str, Any]) -> bool:
    """Whether the findings alone, without the record of the scan, are a reason."""
    return reason_to_leave_out([], json.dumps(report).encode(), Path("report.json")) is not None


def _run(result: dict[str, Any], *rules: dict[str, Any], extension: bool = False) -> dict[str, Any]:
    driver: dict[str, Any] = {"name": "Semgrep OSS", "rules": [] if extension else rules}
    extensions = [{"name": "pack", "rules": rules}] if extension else []
    return {"tool": {"driver": driver, "extensions": extensions}, "results": [result]}


def _sarif(*runs: dict[str, Any]) -> dict[str, Any]:
    return {"version": "2.1.0", "runs": runs}


def _trivy(**result: Any) -> dict[str, Any]:
    target = {"Target": "Dockerfile", "Class": "config", **result}
    return {"SchemaVersion": 2, "ArtifactName": ".", "Results": [target]}


@pytest.mark.parametrize(
    "name",
    [
        "hardcoded_password_string",  # Bandit B105
        "Look for hardcoded credentials",  # gosec G101
        "Ensure no hard-coded secrets exist in EC2 user data",  # Checkov CKV_AWS_46
        "Ensure no hard coded API token exist in the provider",  # Checkov CKV_BCW_1
        "Ensure no hard coded OCI private key in provider",  # Checkov CKV_OCI_1
        "SecureString parameter should not have hardcoded default values",  # CKV_AZURE_131
        "Use of Hardcoded Cryptographic Key",
        "HARD_CODE_KEY",  # FindSecBugs
        "detected-private-key",  # Semgrep
        "detected-github-token",  # Semgrep
        "User Data Contains Encoded Private Key",  # KICS
        "Amplify App Access Token Exposed",  # KICS
        # Trivy GCP-0037, CLDSTK-0001, AWS-0029, KSV-01010 and AWS-0036.
        "The encryption key used to encrypt a compute disk has been specified in plaintext.",
        "No sensitive data stored in user_data",
        "User data for EC2 instances must not contain sensitive AWS keys",
        "ConfigMap with sensitive content",
        "ConfigMap contains sensitive content",
        "Task definition defines sensitive environment variable(s).",
        "AVD-AWS-0122",
        "CWE-259",
        "CWE-321",
        "external/cwe/cwe-798",
    ],
)
def test_a_rule_that_reports_a_secret_in_a_file(name: str) -> None:
    assert _is_left_out(_sarif(_run({"ruleId": name})))


@pytest.mark.parametrize(
    "name",
    [
        "aws_instance should activate session tokens for Instance Metadata Service.",
        "Access keys should be rotated at least every 90 days",
        "VM disks should be encrypted with Customer Supplied Encryption Keys",
        "Elasticsearch domain uses plaintext traffic for node to node communication.",
        "Sensitive Port Is Exposed To Entire Network",
        "Clear-text logging of sensitive information",
        "hardcoded_sql_expressions",
        "CWE-312",
        "CWE-7980",
    ],
)
def test_a_rule_about_something_else(name: str) -> None:
    assert not _is_left_out(_sarif(_run({"ruleId": name})))


@pytest.mark.parametrize(
    "run",
    [
        _run({"ruleId": "hardcoded-password"}),
        _run({"rule": {"id": "hardcoded-password"}}),
        _run({"ruleIndex": 0}, {"id": "hardcoded-password"}),
        _run(
            {"rule": {"index": 0, "toolComponent": {"index": 0}}},
            {"id": "R1", "name": "HardcodedCredentials"},
            extension=True,
        ),
        _run({"ruleId": "R1"}, {"id": "R1", "properties": {"cwe": ["CWE-321"]}}),
        _run({"ruleId": "R1"}, {"id": "R1", "properties": {"cwe": "CWE-321"}}),
        _run({"ruleId": "R1", "properties": {"tags": ["CWE-798"]}}),
        _run({"ruleId": "R1", "properties": {"cwe": ["CWE-798"]}}),
        # Snyk Code can write the index of one rule and the id of another.
        _run({"ruleId": "R2", "ruleIndex": 0}, {"id": "R1"}, {"id": "R2", "name": "NoPassword"}),
        _run({"ruleId": "R1", "ruleIndex": 1}, {"id": "R1"}, {"id": "R2", "name": "NoPassword"}),
    ],
    ids=[
        *("rule-id", "rule-reference", "descriptor", "extension"),
        *("cwe-list", "cwe-text", "tag-of-the-result", "cwe-of-the-result"),
        *("by-id-only", "by-index-only"),
    ],
)
def test_where_a_sarif_result_names_its_rule(run: dict[str, Any]) -> None:
    # The second run of a merged report counts like the first.
    assert _is_left_out(_sarif(_run({"ruleId": "sql-injection"}), run))


def test_the_json_of_an_unknown_scanner_is_left_out_when_it_has_results() -> None:
    """Up to 4.3.6 `run` recorded these files as clean reports of OSV-Scanner."""
    folder = Path("tests/fixtures/real/bandit")
    found, clean = ((folder / name).read_bytes() for name in ("bandit.json", "bandit-clean.json"))

    assert reason_to_leave_out([], found, Path("report.json")) == (
        "an unknown scanner wrote it and it has results, so it can quote a secret"
    )
    assert reason_to_leave_out([], clean, Path("report.json")) is None


@pytest.mark.parametrize(
    ("case", "left_out"),
    [
        ('name="hardcoded_password_string"><error/>', True),  # Bandit
        ('name="org.ruff.S105"><failure message="Possible hardcoded password"/>', True),
        ('name="[NONE][CKV_SECRET_2] AWS Access Key"><failure/>', True),  # Checkov
        ('name="app.py" classname="generic.secrets.gcp"><failure/>', True),
        ('name="snyk-api-token has detected a secret in file a.sh, line 2."><failure/>', True),
        ('name="line 3"><failure type="Passwords And Secrets"/>', True),
        (f'name="[HIGH] CVE-2018-18074"><failure message="{_LEAK}"/>', False),  # Trivy
        ('name="test_sum"><failure message="assert 1 == 2"/>', False),
        ('name="test_password_reset">', False),
    ],
)
def test_only_a_failed_case_of_a_junit_report_names_a_rule(case: str, left_out: bool) -> None:
    report = f"<testsuites><testsuite><testcase {case}</testcase></testsuite></testsuites>"

    assert bool(reason_to_leave_out([], report.encode(), Path("junit.xml"))) is left_out


@pytest.mark.parametrize(("failure", "left_out"), [("<failure/>", True), ("", False)])
def test_a_failed_case_of_a_suite_with_the_name_of_a_rule(failure: str, left_out: bool) -> None:
    """gosec names the suite after the rule, and the case after the line of the finding."""
    case = f'<testcase name="main.go:15:2">{failure}</testcase>'
    suite = f'<testsuite name="Potential hardcoded credentials">{case}</testsuite>'
    report = f'<testsuites><testsuite name="Errors unhandled"/>{suite}</testsuites>'

    assert bool(reason_to_leave_out([], report.encode(), Path("gosec.xml"))) is left_out


def test_a_file_that_is_neither_json_nor_xml_names_no_rule() -> None:
    lines = b'{"entry_type": "eval", "detector": "secret"}\n{"entry_type": "eval"}\n'

    assert reason_to_leave_out([], lines, Path("garak.report.jsonl")) is None


@pytest.mark.parametrize(
    "results",
    [
        [{"packages": [{"vulnerabilities": [{"id": "GHSA-x84v-xcm2-53pg", "summary": _LEAK}]}]}],
        {"version": 3, "results": [{"success": True}]},
    ],
    ids=["OSV-Scanner", "promptfoo"],
)
def test_a_report_with_results_that_the_collector_reads_is_packed(results: object) -> None:
    assert not _is_left_out({"results": results})


@pytest.mark.parametrize("rule_id", ["SNYK-PYTHON-REQUESTS-72435", "PYSEC-2018-28", "GMS-2018-1"])
def test_an_advisory_can_have_the_id_of_its_database(rule_id: str) -> None:
    rule = {"id": rule_id, "shortDescription": {"text": _LEAK}}

    assert not _is_left_out(_sarif(_run({"ruleId": rule_id}, rule)))


@pytest.mark.parametrize(
    ("rule_id", "title"),
    [
        ("SNYK-CC-K8S-1", "Password in a ConfigMap"),
        ("snyk-api-token", "Hard-coded token of Snyk"),  # Gitleaks
    ],
)
def test_a_rule_that_starts_like_an_advisory_of_snyk(rule_id: str, title: str) -> None:
    rule = {"id": rule_id, "shortDescription": {"text": title}}

    assert _is_left_out(_sarif(_run({"ruleId": rule_id}, rule)))


def test_a_sarif_result_that_somebody_accepted_is_still_quoted() -> None:
    """Checkov writes it for a resource with ``#checkov:skip=CKV_AWS_41``."""
    rule = {"id": "CKV_AWS_41", "name": "Ensure no hard coded AWS access key exists in provider"}
    result = {"ruleId": "CKV_AWS_41", "suppressions": [{"kind": "inSource"}]}

    assert _is_left_out(_sarif(_run(result, rule)))


@pytest.mark.parametrize(
    ("first", "second"), [("hardcoded", "key"), ("token", "exposed"), ("key", "plaintext")]
)
def test_the_two_words_of_a_rule_are_at_most_sixty_characters_apart(
    first: str, second: str
) -> None:
    near, far = (f"{first}{'.' * distance}{second}" for distance in (60, 61))

    assert _is_left_out(_sarif(_run({"ruleId": near})))
    assert not _is_left_out(_sarif(_run({"ruleId": far})))


def test_the_two_words_of_a_rule_are_in_the_same_text() -> None:
    title = {"text": "Sort by key"}

    assert _is_left_out(_sarif(_run({"ruleIndex": 0}, {"name": "encoded key"})))
    assert not _is_left_out(
        _sarif(_run({"ruleIndex": 0}, {"name": "encoded", "shortDescription": title}))
    )


@pytest.mark.parametrize("advisory", ["CVE-2018-18074", "GHSA-x84v-xcm2-53pg"])
def test_the_title_of_an_advisory_is_not_about_a_secret_in_the_code(advisory: str) -> None:
    rule = {"id": advisory, "shortDescription": {"text": _LEAK}}
    identifiers = [{"type": "gemnasium", "value": "1"}]
    finding = {"name": _LEAK, "identifiers": identifiers}
    gitlab = {"version": "15.0.7", "vulnerabilities": [finding]}

    assert not _is_left_out(_sarif(_run({"ruleId": advisory}, rule)))
    assert _is_left_out(gitlab)
    identifiers.append({"type": advisory[:4].strip("-").lower(), "value": advisory})
    assert not _is_left_out(gitlab)


def test_a_cve_among_the_tags_does_not_make_an_advisory() -> None:
    tags = ["CVE-2018-18074", "CWE-798"]

    assert _is_left_out(_sarif(_run({"ruleId": "R1"}, {"id": "R1", "properties": {"tags": tags}})))


@pytest.mark.parametrize(
    ("kind", "finding", "left_out"),
    [
        ("misconfiguration", {"ID": "DS-0031", "Title": "Secrets passed via `build-args`"}, True),
        ("misconfiguration", {"ID": "DS-0002", "Title": "Image user should not be 'root'"}, False),
        ("secret", {"RuleID": "github-pat", "Title": "GitHub Personal Access Token"}, True),
        ("vulnerability", {"VulnerabilityID": "X-1", "Title": "requests: credentials leak"}, False),
    ],
)
def test_a_trivy_finding_that_somebody_accepted_is_still_quoted(
    kind: str, finding: dict[str, str], left_out: bool
) -> None:
    """Trivy moves it to this list with ``--show-suppressed``, and the scan is clean."""
    accepted = {"Type": kind, "Status": "ignored", "Source": ".trivyignore", "Finding": finding}

    assert _is_left_out(_trivy(ExperimentalModifiedFindings=[accepted])) is left_out


_LONG = "a" * 500_000


@pytest.mark.parametrize(
    "rule",
    [
        {"shortDescription": {"text": _LONG}},
        {"properties": {"tags": ["a"] * 100_000}},
        {"id": f"snyk-{_LONG}"},
    ],
    ids=["title", "tags", "id"],
)
def test_a_rule_with_thousands_of_results_is_searched_once(rule: dict[str, Any]) -> None:
    """It was searched for each result, so a report of 1 MB took minutes."""
    result = {"ruleIndex": 0}
    report = _sarif({**_run(result, rule), "results": [result] * 10_000})

    start = time.perf_counter()
    assert not _is_left_out(report)
    assert time.perf_counter() - start < 5


def test_a_suite_with_thousands_of_failed_cases_is_searched_once() -> None:
    cases = "<testcase><failure/></testcase>" * 10_000
    report = f"<testsuite name='{_LONG}'>{cases}</testsuite>".encode()

    start = time.perf_counter()
    assert reason_to_leave_out([], report, Path("junit.xml")) is None
    assert time.perf_counter() - start < 5
