"""What `vex` writes about a statement that somebody else made.

A published VEX document is a claim. It may not give a reason its source did not
give, it may not say `affected` of the version that has the fix, and a supplier
statement that has no effect has to be reported.
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from evidence_collector.cli.main import app
from evidence_collector.domain.enums import (
    ConfidenceLevel,
    EvidenceStatus,
    EvidenceType,
    ReleaseStatus,
    SubjectType,
)
from evidence_collector.domain.models import (
    Application,
    EvidenceBundle,
    EvidenceSource,
    NormalizedEvidence,
    ReleaseContext,
    Summary,
)
from evidence_collector.exporters.vex import build_openvex
from evidence_collector.parsers.vex import parse_vex

_CVE = "CVE-2024-12345"
_PURL = "pkg:generic/acme/api@1.0"
_GOVULNCHECK = (
    Path(__file__).parents[1] / "fixtures" / "real" / "govulncheck" / "two-modules.openvex.json"
)
_JUSTIFICATIONS = {
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
}
_NO_REASON = "The source gives no justification."
_NO_ACTION = "The source gives no action."


def _errors(statement: dict[str, Any]) -> list[str]:
    """The rules `go-vex`, the OpenVEX reference library, checks for each status."""
    status = statement["status"]
    has = {
        key
        for key in ("justification", "impact_statement", "action_statement")
        if statement.get(key)
    }
    allowed = {
        "not_affected": {"justification", "impact_statement"},
        "affected": {"action_statement"},
    }.get(status, set())
    errors = [f"{key} is not for {status}" for key in sorted(has - allowed)]
    if status in ("not_affected", "affected") and not has & allowed:
        errors.append(f"{status} gives none of {sorted(allowed)}")
    if "justification" in has and statement["justification"] not in _JUSTIFICATIONS:
        errors.append(f"unknown justification {statement['justification']}")
    return errors


def _bundle(*cves: str, analysis: dict[str, Any] | None = None) -> EvidenceBundle:
    now = datetime(2026, 12, 22, tzinfo=UTC)
    evidence = NormalizedEvidence(
        evidence_id="sca-1",
        evidence_type=EvidenceType.SBOM if analysis else EvidenceType.SCA_SCAN,
        source=EvidenceSource(name="trivy", kind="sca"),
        producer="trivy",
        subject_type=SubjectType.ARTIFACT,
        subject_ref="acme/api@1.0",
        status=EvidenceStatus.GENERATED,
        confidence=ConfidenceLevel.HIGH,
        release_id="1.0",
        commit_sha="abcdef1234567890",
        cve_ids=list(cves),
        metadata={"sbom_vex_analyses": [{"cve_id": cves[0], **analysis}]} if analysis else {},
    )
    return EvidenceBundle(
        bundle_id="bundle-vex",
        generated_at=now,
        application=Application(name="acme-api", repository="acme/api"),
        release=ReleaseContext(release_id="1.0", commit_sha="abcdef1234567890"),
        evidence=[evidence],
        control_evaluations=[],
        gaps=[],
        exceptions=[],
        summary=Summary(
            total_controls=0,
            controls_met=0,
            controls_partial=0,
            controls_missing=0,
            controls_waived=0,
            controls_not_applicable=0,
            release_status=ReleaseStatus.READY,
            evidence_coverage_score=0,
            confidence_score=0,
        ),
    )


def _write(path: Path, document: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _openvex(**statement: Any) -> dict[str, Any]:
    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "statements": [
            {"vulnerability": {"name": _CVE}, "products": [{"@id": _PURL}], **statement}
        ],
    }


def _cyclonedx(analysis: dict[str, Any], **vulnerability: Any) -> dict[str, Any]:
    return {
        "bomFormat": "CycloneDX",
        "vulnerabilities": [
            {"id": _CVE, "analysis": analysis, "affects": [{"ref": _PURL}], **vulnerability}
        ],
    }


def _csaf(product_status: dict[str, list[str]], **vulnerability: Any) -> dict[str, Any]:
    """Product `ours` is the release, `other` is another product of the supplier."""
    return {
        "document": {"category": "csaf_vex"},
        "product_tree": {
            "full_product_names": [
                {
                    "product_id": "ours",
                    "name": "API 1.0",
                    "product_identification_helper": {"purl": _PURL},
                },
                {"product_id": "other", "name": "API 0.9"},
            ],
            "product_groups": [{"group_id": "current", "product_ids": ["ours"]}],
        },
        "vulnerabilities": [{"cve": _CVE, "product_status": product_status, **vulnerability}],
    }


def _vex(tmp_path: Path, *arguments: str | Path, cves: tuple[str, ...] = (_CVE,)) -> Any:
    """Run `vex` over a bundle with ``cves``. Returns (console output, document)."""
    bundle = tmp_path / "bundle.json"
    bundle.write_text(_bundle(*cves).model_dump_json(), encoding="utf-8")
    output = tmp_path / "openvex.json"
    options = [str(a) for a in arguments]
    root = ["--json-logs"] if "--json-logs" in options else []
    options = [o for o in options if o != "--json-logs"]
    result = CliRunner(env={"COLUMNS": "400"}).invoke(
        app, [*root, "vex", str(bundle), "--output", str(output), *options]
    )
    assert result.exit_code == 0, result.output
    return result.stdout, json.loads(output.read_text(encoding="utf-8"))


def _merged(tmp_path: Path, document: dict[str, Any]) -> dict[str, Any]:
    """The statement `vex --consume` writes for the CVE, checked against OpenVEX's rules."""
    source = _write(tmp_path / "supplier.json", document)
    (statement,) = _vex(tmp_path, "--consume", source)[1]["statements"]
    assert _errors(statement) == []
    return dict(statement)


# ---------------------------------------------------------------------------
# The status
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("bucket", "status"),
    [
        ("known_affected", "affected"),
        ("first_affected", "affected"),
        ("last_affected", "affected"),
        ("known_not_affected", "not_affected"),
        ("first_fixed", "fixed"),
        ("fixed", "fixed"),
        # CSAF 2.0, 3.2.3.9: "these versions have a fix for the vulnerability
        # and are the vendor-recommended versions for fixing it".
        ("recommended", "fixed"),
        ("under_investigation", "under_investigation"),
    ],
)
def test_every_csaf_product_status_has_its_openvex_status(
    bucket: str, status: str, tmp_path: Path
) -> None:
    statement = _merged(tmp_path, _csaf({"known_affected": ["other"], bucket: ["ours"]}))

    assert statement["status"] == status
    assert "source=csaf-vex" in statement["status_notes"]


@pytest.mark.parametrize(
    ("bucket", "status"),
    [
        ("known_affected", "affected"),
        ("known_not_affected", "not_affected"),
        ("fixed", "fixed"),
        ("under_investigation", "under_investigation"),
    ],
)
def test_a_recommended_version_keeps_the_status_of_its_group(
    bucket: str, status: str, tmp_path: Path
) -> None:
    """CSAF 2.0, 6.1.6: a vendor may recommend a version "from any group", also an affected one."""
    document = _csaf({bucket: ["ours"], "recommended": ["ours"]})

    assert _merged(tmp_path, document)["status"] == status
    statements = parse_vex(_write(tmp_path / "again.json", document))
    assert [s.status for s in statements if "ours" in s.products] == [status]


@pytest.mark.parametrize("bucket", ["known_affected", "fixed", "under_investigation"])
def test_the_impact_a_csaf_source_describes_stays_in_the_notes(bucket: str, tmp_path: Path) -> None:
    """OpenVEX has `impact_statement` for `not_affected` only."""
    impact = "An attacker can read files of the service."
    threats = [{"category": "impact", "details": impact, "product_ids": ["ours"]}]

    statement = _merged(tmp_path, _csaf({bucket: ["ours"]}, threats=threats))

    assert "impact_statement" not in statement
    assert statement["status_notes"] == f"source=csaf-vex; path=supplier.json; {impact}"


def test_a_csaf_threat_about_another_product_is_not_in_the_notes(tmp_path: Path) -> None:
    threats = [
        {"category": "impact", "details": "Removed before shipping.", "product_ids": ["other"]},
        {"category": "exploit_status", "details": "Exploited.", "product_ids": ["ours"]},
    ]
    document = _csaf({"known_affected": ["ours"], "fixed": ["other"]}, threats=threats)

    notes = _merged(tmp_path, document)["status_notes"]

    assert notes == "source=csaf-vex; path=supplier.json; Exploited."


# ---------------------------------------------------------------------------
# Why a product is not affected
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("document", "reason"),
    [
        pytest.param(
            _openvex(status="not_affected", justification="component_not_present"),
            {"justification": "component_not_present"},
            id="openvex justification",
        ),
        pytest.param(
            _openvex(status="not_affected", impact_statement="Only the CLI has the parser."),
            {"impact_statement": "Only the CLI has the parser."},
            id="openvex text",
        ),
        pytest.param(
            _openvex(
                status="not_affected",
                justification="component_not_present",
                impact_statement="We do not ship it.",
            ),
            {"justification": "component_not_present", "impact_statement": "We do not ship it."},
            id="openvex both",
        ),
        pytest.param(
            _openvex(status="not_affected"), {"impact_statement": _NO_REASON}, id="openvex none"
        ),
        pytest.param(
            _openvex(status="not_affected", justification="not_reachable"),
            {"impact_statement": _NO_REASON},
            id="openvex unknown justification",
        ),
        pytest.param(
            _cyclonedx({"state": "not_affected", "justification": "code_not_present"}),
            {"justification": "vulnerable_code_not_present"},
            id="cyclonedx justification",
        ),
        pytest.param(
            _cyclonedx({"state": "false_positive", "detail": "Same name, other project."}),
            {"impact_statement": "Same name, other project."},
            id="cyclonedx text",
        ),
        pytest.param(
            _cyclonedx({"state": "not_affected"}),
            {"impact_statement": _NO_REASON},
            id="cyclonedx none",
        ),
        pytest.param(
            _csaf(
                {"known_not_affected": ["other", "ours"]},
                flags=[
                    {"label": "component_not_present", "product_ids": ["other"]},
                    {"label": "vulnerable_code_not_present", "product_ids": ["ours"]},
                ],
                # Red Hat writes the severity here, next to a flag.
                threats=[{"category": "impact", "details": "Low", "product_ids": ["ours"]}],
            ),
            {"justification": "vulnerable_code_not_present"},
            id="csaf flag of the product",
        ),
        pytest.param(
            _csaf(
                {"known_not_affected": ["ours"]},
                flags=[{"label": "inline_mitigations_already_exist", "group_ids": ["current"]}],
            ),
            {"justification": "inline_mitigations_already_exist"},
            id="csaf flag of a group",
        ),
        pytest.param(
            _csaf(
                {"known_not_affected": ["other", "ours"]},
                flags=[{"label": "component_not_present", "product_ids": ["other"]}],
                threats=[
                    {"category": "exploit_status", "details": "Exploited."},
                    {"category": "impact", "details": "Not in 0.9.", "product_ids": ["other"]},
                    {"category": "impact", "details": "Removed in 1.0.", "product_ids": ["ours"]},
                ],
            ),
            {"impact_statement": "Removed in 1.0."},
            id="csaf text of the product",
        ),
        pytest.param(
            _csaf(
                {"known_not_affected": ["ours"]},
                flags=[{"label": "component_not_present", "group_ids": ["retired"]}],
            ),
            {"impact_statement": _NO_REASON},
            id="csaf flag of an unknown group",
        ),
    ],
)
def test_not_affected_gives_the_reason_of_its_source_and_no_other(
    document: dict[str, Any], reason: dict[str, str], tmp_path: Path
) -> None:
    statement = _merged(tmp_path, document)

    assert statement["status"] == "not_affected"
    given = {k: statement[k] for k in ("justification", "impact_statement") if k in statement}
    assert given == reason


def test_a_justification_openvex_does_not_define_is_kept_in_the_notes(tmp_path: Path) -> None:
    statement = _merged(tmp_path, _openvex(status="not_affected", justification="not_reachable"))

    assert "source justification=not_reachable" in statement["status_notes"]


@pytest.mark.parametrize(
    ("analysis", "reason"),
    [
        ({"detail": "Test-only code."}, {"impact_statement": "Test-only code."}),
        ({}, {"impact_statement": _NO_REASON}),
        (
            {"justification": "code_not_reachable", "detail": "Dead path."},
            {"justification": "vulnerable_code_not_in_execute_path"},
        ),
    ],
)
def test_an_analysis_inside_the_sbom_gets_no_invented_reason(
    analysis: dict[str, str], reason: dict[str, str]
) -> None:
    bundle = _bundle(_CVE, analysis={"state": "not_affected", **analysis})

    (statement,) = build_openvex(bundle)["statements"]

    assert _errors(statement) == []
    given = {k: statement[k] for k in ("justification", "impact_statement") if k in statement}
    assert given == reason


# ---------------------------------------------------------------------------
# What to do when it is
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("document", "action"),
    [
        (_openvex(status="affected", action_statement="Update to 1.1."), "Update to 1.1."),
        (_openvex(status="affected"), _NO_ACTION),
        (_cyclonedx({"state": "exploitable"}, recommendation="Use 1.1."), "Use 1.1."),
        (_cyclonedx({"state": "exploitable"}, workaround="Turn it off."), "Turn it off."),
        (
            _cyclonedx({"state": "exploitable", "response": ["will_not_fix", "update"]}),
            "CycloneDX response: will_not_fix, update",
        ),
        (_cyclonedx({"state": "exploitable"}), _NO_ACTION),
        (
            _csaf(
                {"known_affected": ["other", "ours"]},
                remediations=[
                    {"category": "vendor_fix", "details": "Use 0.9.1.", "product_ids": ["other"]},
                    {"category": "vendor_fix", "details": "Use 1.1.", "product_ids": ["ours"]},
                ],
            ),
            "Use 1.1.",
        ),
        (_csaf({"known_affected": ["ours"]}), _NO_ACTION),
    ],
)
def test_affected_says_what_its_source_says_to_do(
    document: dict[str, Any], action: str, tmp_path: Path
) -> None:
    statement = _merged(tmp_path, document)

    assert statement["status"] == "affected"
    assert statement["action_statement"] == action


# ---------------------------------------------------------------------------
# Which vulnerability
# ---------------------------------------------------------------------------


def test_the_statements_govulncheck_writes_are_read_by_their_alias(tmp_path: Path) -> None:
    rejected: list[str] = []

    statements = parse_vex(_GOVULNCHECK, rejected)

    assert rejected == []
    assert Counter(s.status for s in statements) == {"affected": 9, "not_affected": 35}
    called = {s.cve_id for s in statements if s.status == "affected"}
    assert "CVE-2022-32149" in called

    cves = tuple(sorted({s.cve_id for s in statements}))
    _, document = _vex(
        tmp_path, "--consume", _GOVULNCHECK, "--product", "Unknown Product", cves=cves
    )
    written = document["statements"]
    assert [e for s in written for e in _errors(s)] == []
    assert {s["vulnerability"]["name"] for s in written if s["status"] == "affected"} == called


def test_a_statement_applies_to_every_cve_among_its_aliases(tmp_path: Path) -> None:
    document = _openvex(status="fixed")
    document["statements"][0]["vulnerability"] = {
        "name": "GO-2024-0001",
        "aliases": ["GHSA-aaaa-bbbb-cccc", _CVE, "CVE-2024-12346"],
    }
    path = _write(tmp_path / "supplier.json", document)

    assert [s.cve_id for s in parse_vex(path)] == [_CVE, "CVE-2024-12346"]


def test_a_cve_in_the_name_wins_over_the_aliases(tmp_path: Path) -> None:
    document = _openvex(status="fixed")
    document["statements"][0]["vulnerability"]["aliases"] = ["CVE-2024-12346"]
    path = _write(tmp_path / "supplier.json", document)

    assert [s.cve_id for s in parse_vex(path)] == [_CVE]


def test_a_cyclonedx_vulnerability_named_by_another_database_is_read(tmp_path: Path) -> None:
    document = _cyclonedx(
        {"state": "resolved"}, id="SNYK-PYTHON-ACME-1", references=[{"id": _CVE}, {"source": {}}]
    )
    path = _write(tmp_path / "supplier.json", document)

    assert [(s.cve_id, s.status) for s in parse_vex(path)] == [(_CVE, "fixed")]


# ---------------------------------------------------------------------------
# What had no effect
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("document", "reason"),
    [
        (_openvex(status="totally_fine"), f"{_CVE} has the unknown status 'totally_fine'"),
        (_openvex(status=["fixed"]), f"{_CVE} has the unknown status \"['fixed']\""),
        (
            {
                "@context": "https://openvex.dev/ns/v0.2.0",
                "statements": [
                    {"vulnerability": {"name": "GHSA-aaaa-bbbb-cccc"}, "status": "fixed"}
                ],
            },
            "'GHSA-aaaa-bbbb-cccc' has no CVE id",
        ),
        (
            {"@context": "https://openvex.dev/ns/v0.2.0", "statements": ["fixed"]},
            "'fixed' has no CVE id",
        ),
        (_cyclonedx({"state": "not-affected"}), f"{_CVE} has the unknown status 'not-affected'"),
        (_csaf({"unknown": ["ours"]}), f"{_CVE} has the unknown status 'unknown'"),
        (_csaf({"fixed": []}), f"{_CVE} names no product"),
        ({"bomFormat": "CycloneDX", "components": []}, "it has no VEX statement"),
        (_cyclonedx({}), "it has no VEX statement"),
    ],
)
def test_a_statement_that_cannot_be_used_is_reported(
    document: dict[str, Any], reason: str, tmp_path: Path
) -> None:
    source = _write(tmp_path / "supplier.json", document)

    output, written = _vex(tmp_path, "--consume", source)

    assert f"Not used from the consumed VEX: supplier.json: {reason}" in output
    assert [s["status"] for s in written["statements"]] == ["under_investigation"]
    event = json.loads(_vex(tmp_path, "--json-logs", "--consume", source)[0])
    assert (event["consumed"], event["applied"], event["rejected"]) == (0, 0, 1)


def test_a_long_list_of_products_or_reasons_is_cut(tmp_path: Path) -> None:
    """Red Hat's document for Log4Shell names 2387 products."""
    names = [f"pkg:rpm/acme/lib{n}@1" for n in range(9)]
    others = {"vulnerability": {"name": _CVE}, "products": names, "status": "fixed"}
    typos = [
        {"vulnerability": {"name": f"CVE-2024-{n}"}, "status": "ok"} for n in range(1000, 1007)
    ]
    document = {**_openvex(status="fixed"), "statements": [others, *typos]}

    output, _ = _vex(tmp_path, "--consume", _write(tmp_path / "supplier.json", document))

    assert (
        f"{_CVE} (pkg:rpm/acme/lib0@1, pkg:rpm/acme/lib1@1, pkg:rpm/acme/lib2@1 and 6 more)"
        in output
    )
    assert "CVE-2024-1004 has the unknown status 'ok' and 2 more" in output
    assert "CVE-2024-1005" not in output


def test_the_text_of_an_unusable_statement_cannot_drive_the_terminal(tmp_path: Path) -> None:
    source = _write(
        tmp_path / "supplier.json", _openvex(status="x\n::add-mask::y\x1b[2J[/bold]" + "z" * 500)
    )

    output, _ = _vex(tmp_path, "--consume", source)

    assert "\x1b" not in output
    assert "\n::add-mask::" not in output
    assert "z" * 100 not in output


@pytest.mark.parametrize(
    ("policy", "applied", "status", "summary"),
    [
        ("last-wins", 1, "affected", "merged 1 of 2 consumed, policy=last-wins"),
        ("first-wins", 0, "under_investigation", "merged 0 of 2 consumed, policy=first-wins"),
    ],
)
def test_the_counts_say_how_many_statements_are_in_the_document(
    policy: str, applied: int, status: str, summary: str, tmp_path: Path
) -> None:
    first = _write(tmp_path / "a.json", _openvex(status="fixed"))
    second = _write(tmp_path / "b.json", _openvex(status="affected"))
    options = ("--consume", first, "--consume", second, "--policy", policy)

    output, document = _vex(tmp_path, *options)

    assert [s["status"] for s in document["statements"]] == [status]
    assert summary in output
    event = json.loads(_vex(tmp_path, "--json-logs", *options)[0])
    assert (event["consumed"], event["applied"], event["skipped"]) == (2, applied, 0)


def test_a_conflict_between_two_suppliers_names_both(tmp_path: Path) -> None:
    first = _write(tmp_path / "a.json", _openvex(status="fixed"))
    second = _write(tmp_path / "b.json", _openvex(status="affected"))
    bundle = tmp_path / "bundle.json"
    bundle.write_text(_bundle("CVE-2024-99999").model_dump_json(), encoding="utf-8")
    command = ["vex", str(bundle), "--output", str(tmp_path / "openvex.json"), "--policy", "fail"]

    result = CliRunner(env={"COLUMNS": "400"}).invoke(
        app, [*command, "--consume", str(first), "--consume", str(second)]
    )

    assert result.exit_code == 3
    message = " ".join(result.output.split())
    assert f"VEX conflict for {_CVE}: {first} says fixed" in message
    assert f"consumed source says affected (openvex / {second})" in message


def test_a_statement_that_agrees_with_the_bundle_leaves_its_source_in_the_notes(
    tmp_path: Path,
) -> None:
    source = _write(tmp_path / "supplier.json", _openvex(status="under_investigation"))

    output, document = _vex(tmp_path, "--consume", source)

    assert document["statements"][0]["status_notes"] == "source=openvex; path=supplier.json"
    assert "merged 1 consumed, policy=last-wins" in output


# ---------------------------------------------------------------------------
# The document does not depend on where the files are
# ---------------------------------------------------------------------------


def test_the_document_is_the_same_wherever_the_consumed_file_is(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    content = _openvex(status="fixed", status_notes="Backported.")
    source = _write(tmp_path / "suppliers" / "acme.json", content)
    elsewhere = _write(tmp_path / "other" / "place" / "acme.json", content)
    monkeypatch.chdir(tmp_path)

    spellings = [Path("suppliers/acme.json"), Path("suppliers/../suppliers/acme.json"), source]
    documents = [_vex(tmp_path, "--consume", path)[1] for path in [*spellings, elsewhere]]

    assert all(document == documents[0] for document in documents)
    notes = documents[0]["statements"][0]["status_notes"]
    assert notes == "source=openvex; path=acme.json; Backported."
