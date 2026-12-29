"""An SBOM inside an in-toto attestation is an SBOM.

A release that shipped its SBOM only signed had no SBOM for the controls: the
Statement was recorded as a generic attestation. These tests use what cosign and
a registry really wrote; see tests/fixtures/real/cosign/README.md.
"""

from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path
from typing import Any

import pytest

from evidence_collector.collectors.local import LocalArtifactCollector
from evidence_collector.domain.enums import ConfidenceLevel, EvidenceStatus, EvidenceType
from evidence_collector.domain.models import NormalizedEvidence, ReleaseContext

REAL = Path("tests/fixtures/real/cosign")
CYCLONEDX = "https://cyclonedx.org/bom"
SPDX = "https://spdx.dev/Document"
SUBJECT = {"name": "app.bin", "digest": {"sha256": "a" * 64}}


def _collect(directory: Path, *files: Path, root: Path | None = None) -> list[NormalizedEvidence]:
    release = ReleaseContext(
        release_id="1.0.0",
        commit_sha="abcdef1234567890",
        branch="main",
        artifact_digest="sha256:" + "b" * 64,
    )
    artifacts = directory / "artifacts"
    artifacts.mkdir()
    for file in files:
        (artifacts / file.name).write_bytes(file.read_bytes())
    collector = LocalArtifactCollector(release, artifacts_dirs=[artifacts], artifact_root=root)
    report = collector.collect()
    assert report.errors == []
    return report.evidence


def _sbom() -> dict[str, Any]:
    document: dict[str, Any] = json.loads((REAL / "sbom.cdx.json").read_text(encoding="utf-8"))
    return document


def _statement(predicate_type: str, predicate: Any, *subjects: dict[str, Any]) -> dict[str, Any]:
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": list(subjects or [SUBJECT]),
        "predicateType": predicate_type,
        "predicate": predicate,
    }


def _write(directory: Path, *statements: dict[str, Any]) -> Path:
    path = directory / "statements.jsonl"
    path.write_text("\n".join(json.dumps(s) for s in statements), encoding="utf-8")
    return path


@pytest.mark.parametrize(
    ("attested", "plain", "envelope"),
    [
        ("sbom.cdx.sigstore.json", "sbom.cdx.json", "sigstore-bundle"),
        ("sbom.cdx.dsse.json", "sbom.cdx.json", "dsse"),
        ("sbom.cdx.statement.json", "sbom.cdx.json", "statement"),
        ("sbom.spdx.sigstore.json", "sbom.spdx.json", "sigstore-bundle"),
        ("sbom.spdx.dsse.json", "sbom.spdx.json", "dsse"),
        ("sbom.spdx.statement.json", "sbom.spdx.json", "statement"),
    ],
)
def test_the_record_is_the_one_of_the_plain_file_and_says_where_it_came_from(
    tmp_path: Path, attested: str, plain: str, envelope: str
) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    (expected,) = _collect(tmp_path / "a", REAL / plain)
    (record,) = _collect(tmp_path / "b", REAL / attested)

    assert record.evidence_type is EvidenceType.SBOM
    assert record.status is EvidenceStatus.GENERATED
    assert record.confidence is ConfidenceLevel.HIGH
    for name in ("producer", "findings_count", "cve_ids"):
        assert getattr(record, name) == getattr(expected, name)
    assert expected.metadata.items() <= record.metadata.items()
    assert record.subject_ref == "app.bin"
    assert record.metadata["sbom_subject"] == expected.subject_ref

    assert record.source.kind == "in-toto-sbom"
    assert record.raw is not None and record.raw.content_type == "application/json"
    assert record.metadata["envelope"] == envelope
    assert record.metadata["predicate_type"] in {CYCLONEDX, SPDX}
    assert record.metadata["attested_subject"]["name"] == "app.bin"
    assert len(record.metadata["attested_subject"]["digests"]["sha256"]) == 64
    assert record.summary == f"{expected.summary}, from an unverified attestation of app.bin"


def test_a_registry_download_gives_one_record_per_attestation(tmp_path: Path) -> None:
    records = _collect(tmp_path, REAL / "registry.jsonl")
    assert [record.evidence_type for record in records] == [EvidenceType.SBOM] * 2
    assert [record.findings_count for record in records] == [{"components": 3}, {"components": 12}]
    assert [record.metadata["envelope"] for record in records] == ["sigstore-bundle", "dsse"]


@pytest.mark.parametrize(
    "predicate_type", [CYCLONEDX, f"{CYCLONEDX}/v1", f"{CYCLONEDX}/v1.4", SPDX, f"{SPDX}/v2.3"]
)
def test_a_version_in_the_predicate_type_makes_no_difference(
    tmp_path: Path, predicate_type: str
) -> None:
    (record,) = _collect(tmp_path, _write(tmp_path, _statement(predicate_type, _sbom())))
    assert record.evidence_type is EvidenceType.SBOM
    # The content decides the format, because the type of any of them can be wrong.
    assert record.producer == "cyclonedx"
    assert record.metadata["predicate_type"] == predicate_type


def _too_deep() -> dict[str, Any]:
    component: dict[str, Any] = {"type": "library", "name": "leaf"}
    for _ in range(1001):
        component = {"type": "library", "name": "node", "components": [component]}
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [component]}


@pytest.mark.parametrize(
    ("predicate_type", "predicate", "reason"),
    [
        (CYCLONEDX, {}, "is not a CycloneDX or SPDX document in JSON"),
        (CYCLONEDX, {"hello": "world"}, "is not a CycloneDX or SPDX document in JSON"),
        (SPDX, "SPDXVersion: SPDX-2.3", "is not a CycloneDX or SPDX document in JSON"),
        (CYCLONEDX, _too_deep(), "nest deeper than 1000 levels"),
        (f"{CYCLONEDX}b", _sbom(), f"unrecognized in-toto predicate {CYCLONEDX}b"),
    ],
    ids=["empty", "other-json", "tag-value", "too-deep", "another-type"],
)
def test_what_is_not_an_sbom_stays_a_generic_attestation(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    predicate_type: str,
    predicate: Any,
    reason: str,
) -> None:
    statement = _statement(predicate_type, predicate, SUBJECT, {"name": "other.bin"})
    with caplog.at_level(logging.WARNING):
        (record,) = _collect(tmp_path, _write(tmp_path, statement))
    assert record.evidence_type is EvidenceType.GENERIC_ATTESTATION
    assert record.subject_ref == "app.bin"
    assert record.status is EvidenceStatus.UNKNOWN
    assert record.metadata["predicate_recognized"] is False
    assert record.summary == f"in-toto Statement with unrecognized predicate {predicate_type}"
    assert reason in caplog.text


def test_an_sbom_that_python_reads_and_cannot_write_stays_a_generic_attestation(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Python 3.14 reads 9,000 nested objects and writes 6,000."""
    file = _write(tmp_path, _statement(CYCLONEDX, _sbom()))

    def too_deep(*_: Any, **__: Any) -> str:
        raise RecursionError

    monkeypatch.setattr(json, "dumps", too_deep)
    with caplog.at_level(logging.WARNING):
        (record,) = _collect(tmp_path, file)
    assert record.evidence_type is EvidenceType.GENERIC_ATTESTATION
    assert "the https://cyclonedx.org/bom predicate is nested too deeply" in caplog.text


@pytest.mark.parametrize("name", ["vex.sigstore.json", "cbom.sigstore.json"])
def test_a_vex_or_a_cbom_is_not_an_sbom(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, name: str
) -> None:
    """They come under the predicate type of an SBOM, and list no software."""
    with caplog.at_level(logging.WARNING):
        (record,) = _collect(tmp_path, REAL / name)
    assert record.evidence_type is EvidenceType.GENERIC_ATTESTATION
    assert record.status is EvidenceStatus.UNKNOWN
    assert "is a VEX, a CBOM or a declaration, and lists no software" in caplog.text


_CYCLONEDX_16 = {"bomFormat": "CycloneDX", "specVersion": "1.6"}
_SPDX_3 = {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"}
_VULNERABILITIES = [{"id": "CVE-2021-44228"}]
_ASSESSMENT = {"type": "security_VexNotAffectedVulnAssessmentRelationship"}
_KEY = {"type": "cryptographic-asset", "name": "signing key"}
_LIBRARY = {"type": "library", "name": "requests"}


@pytest.mark.parametrize(
    ("document", "expected"),
    [
        ({**_SPDX_3, "@graph": [_ASSESSMENT]}, "generic_attestation"),
        ({**_SPDX_3, "@graph": [_ASSESSMENT, {"type": "software_Package"}]}, "sbom"),
        ({**_SPDX_3, "@graph": [{"type": "software_Package"}]}, "sbom"),
        ({**_CYCLONEDX_16, "metadata": {"component": _KEY}}, "generic_attestation"),
        ({**_CYCLONEDX_16, "components": [_KEY, _LIBRARY]}, "sbom"),
        ({**_CYCLONEDX_16, "declarations": {"claims": [{}]}}, "generic_attestation"),
        (
            {
                **_CYCLONEDX_16,
                "vulnerabilities": _VULNERABILITIES,
                "metadata": {"component": {"type": "application", "components": [_LIBRARY]}},
            },
            "sbom",
        ),
        (
            {**_CYCLONEDX_16, "vulnerabilities": _VULNERABILITIES, "services": [{"name": "api"}]},
            "sbom",
        ),
    ],
    ids=[
        "spdx-3-vex",
        "spdx-3-sbom-with-vex",
        "spdx-3-sbom",
        "cbom-of-one-key",
        "cbom-with-library",
        "declaration",
        "library-inside-the-subject",
        "service",
    ],
)
def test_the_document_has_to_list_software(
    tmp_path: Path, document: dict[str, Any], expected: str
) -> None:
    (record,) = _collect(tmp_path, _write(tmp_path, _statement(f"{SPDX}/v3", document)))
    assert record.evidence_type == expected


def test_an_sbom_with_no_components_counts_as_the_plain_one_does(tmp_path: Path) -> None:
    empty = {**_sbom(), "components": []}
    (record,) = _collect(tmp_path, _write(tmp_path, _statement(CYCLONEDX, empty)))
    assert record.evidence_type is EvidenceType.SBOM
    assert record.findings_count == {"components": 0}


def test_one_sbom_attested_twice_in_a_file_gives_one_record(tmp_path: Path) -> None:
    """`cosign attest` runs once per tag, and a registry returns every one of them."""
    statement = _statement(CYCLONEDX, _sbom())
    (record,) = _collect(tmp_path, _write(tmp_path, statement, statement))
    assert record.evidence_type is EvidenceType.SBOM


def test_one_sbom_attested_in_two_files_gives_two_records(tmp_path: Path) -> None:
    statement = _statement(CYCLONEDX, _sbom())
    one, two = tmp_path / "one.json", tmp_path / "two.json"
    one.write_text(json.dumps(statement), encoding="utf-8")
    two.write_text(json.dumps(statement, indent=2), encoding="utf-8")
    records = _collect(tmp_path, one, two)
    assert len({record.evidence_id for record in records}) == 2


def test_two_sboms_of_one_artifact_give_two_records(tmp_path: Path) -> None:
    """A build can write one for each package manager, with as many components in both."""
    npm, cargo = _sbom(), _sbom()
    for sbom, name in ((npm, "pkg:npm/app"), (cargo, "pkg:cargo/app")):
        del sbom["serialNumber"]
        sbom["metadata"]["component"] = {"type": "application", "name": "app", "purl": name}
    file = _write(tmp_path, _statement(CYCLONEDX, npm), _statement(CYCLONEDX, cargo))
    records = _collect(tmp_path, file)
    assert [record.subject_ref for record in records] == ["app.bin"] * 2
    assert len({record.metadata["sbom_subject"] for record in records}) == 2
    assert len({record.evidence_id for record in records}) == 2


def test_two_sboms_with_one_summary_give_two_records(tmp_path: Path) -> None:
    """They have one name, as many components and no serial number, but other dependencies."""
    first, second = _sbom(), _sbom()
    for sbom in (first, second):
        del sbom["serialNumber"]
    second["components"][0]["name"] = "another"
    statements = [_statement(CYCLONEDX, sbom) for sbom in (first, second, first)]
    records = _collect(tmp_path, _write(tmp_path, *statements))
    assert [record.evidence_type for record in records] == [EvidenceType.SBOM] * 2
    assert len({record.evidence_id for record in records}) == 2


_ODD_SPDX = {
    "spdxVersion": "SPDX-2.3",
    "packages": [{"name": "a"}],
    "relationships": [{"relationshipType": ["DEPENDS_ON"]}],
}
_BLANK_NAME = {"bomFormat": "CycloneDX", "metadata": {"component": {"name": " "}}}


@pytest.mark.parametrize("odd", [_ODD_SPDX, _BLANK_NAME], ids=["relationship", "blank-name"])
def test_an_odd_sbom_does_not_lose_the_next_one(tmp_path: Path, odd: dict[str, Any]) -> None:
    nameless = {**_statement(CYCLONEDX, odd), "subject": []}
    records = _collect(tmp_path, _write(tmp_path, nameless, _statement(CYCLONEDX, _sbom())))
    assert [record.evidence_type for record in records] == [EvidenceType.SBOM] * 2


def test_the_other_statements_of_the_file_keep_their_ids(tmp_path: Path) -> None:
    """The position of a Statement in its file is part of its id, from the second one on."""
    other = "https://example.com/a/v1"
    file = _write(
        tmp_path, _statement(other, {}), _statement(CYCLONEDX, _sbom()), _statement(other, {})
    )
    first, _, third = _collect(tmp_path, file)
    file_hash = f"sha256:{hashlib.sha256(file.read_bytes()).hexdigest()}"
    for record, parts in (
        (first, [file_hash, other, "1.0.0"]),
        (third, [file_hash, other, "2", "1.0.0"]),
    ):
        digest = hashlib.sha256("||".join(parts).encode("utf-8")).hexdigest()[:12]
        assert record.evidence_id == f"stmt-{digest}"


def test_an_sbom_that_names_nothing_takes_the_subject_of_its_statement(tmp_path: Path) -> None:
    """The digest of the release would say that the SBOM is of the release."""
    nameless = _sbom()
    del nameless["metadata"]["component"]
    (record,) = _collect(tmp_path, _write(tmp_path, _statement(CYCLONEDX, nameless)))
    assert record.evidence_type is EvidenceType.SBOM
    assert record.subject_ref == "app.bin"
    assert "sbom_subject" not in record.metadata


def test_a_statement_with_no_subject_leaves_the_name_of_the_sbom(tmp_path: Path) -> None:
    statement = {**_statement(CYCLONEDX, _sbom()), "subject": []}
    (record,) = _collect(tmp_path, _write(tmp_path, statement))
    assert record.subject_ref == "payments-api@2026.4.10"
    assert "attested_subject" not in record.metadata
    assert record.summary is not None and record.summary.endswith("an unverified attestation")


@pytest.mark.parametrize("count", [1, 3000])
def test_only_the_first_of_many_subjects_is_recorded(tmp_path: Path, count: int) -> None:
    """BuildKit makes every file of a local export a subject."""
    others = [{"name": f"file-{n}", "digest": {"sha256": "c" * 64}} for n in range(count)]
    (record,) = _collect(
        tmp_path, _write(tmp_path, _statement(CYCLONEDX, _sbom(), SUBJECT, *others))
    )
    assert record.metadata["attested_subject"] == {"name": "app.bin", "digests": SUBJECT["digest"]}
    assert record.summary is not None and record.summary.endswith(f"of app.bin and {count} more")
    assert "file-0" not in record.model_dump_json()


def test_a_local_path_does_not_reach_the_record(tmp_path: Path) -> None:
    """On Windows, `cosign attest-blob` writes the full path of the file as the name of the
    subject, and the SBOM of a directory has the path of the directory as its own name.
    """
    subject = {**SUBJECT, "name": str(tmp_path / "app.bin")}
    sbom = _sbom()
    sbom["metadata"]["component"] = {"type": "file", "name": str(tmp_path / "src")}
    file = _write(tmp_path, _statement(CYCLONEDX, sbom, subject))
    (record,) = _collect(tmp_path, file, root=tmp_path)
    assert record.subject_ref == record.metadata["attested_subject"]["name"] == "app.bin"
    assert record.metadata["sbom_subject"] == "src"
    assert record.summary is not None and record.summary.endswith("attestation of app.bin")


def test_the_summary_says_unverified_whatever_the_name_of_the_subject(tmp_path: Path) -> None:
    subject = {"name": "x" * 5000, "digest": {"sha256": "a" * 64}}
    (record,) = _collect(tmp_path, _write(tmp_path, _statement(CYCLONEDX, _sbom(), subject)))
    assert record.summary is not None and "from an unverified attestation" in record.summary


def test_the_cves_of_the_sbom_are_recorded_and_its_analyses_are_not(tmp_path: Path) -> None:
    """It can be the SBOM of a base image, and `vex` would publish them for this release."""
    sbom = _sbom()
    sbom["vulnerabilities"] = [{"id": "CVE-2021-44228", "analysis": {"state": "not_affected"}}]
    (record,) = _collect(tmp_path, _write(tmp_path, _statement(CYCLONEDX, sbom)))
    assert record.cve_ids == ["CVE-2021-44228"]
    assert "sbom_vex_analyses" not in record.metadata
