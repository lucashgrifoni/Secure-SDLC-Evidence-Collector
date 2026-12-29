"""A VEX, a CBOM or a declaration has the format of an SBOM and is none.

CycloneDX and SPDX 3 write all of them in one format. A release that shipped such a
file and no SBOM was `ready`: the record said `generated`, with 0 components.
"""

from __future__ import annotations

import base64
import json
import logging
from pathlib import Path
from typing import Any

import pytest

from evidence_collector.collectors.local import LocalArtifactCollector
from evidence_collector.domain.enums import EvidenceStatus, EvidenceType
from evidence_collector.domain.models import NormalizedEvidence, ReleaseContext

SIGNED = Path("tests/fixtures/real/cosign")
CYCLONEDX = {"bomFormat": "CycloneDX", "specVersion": "1.6"}
SPDX_2 = {"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "name": "app"}
SPDX_3 = {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"}
VULNERABILITIES = [{"id": "CVE-2021-44228", "analysis": {"state": "exploitable"}}]
ASSESSMENT = {"type": "security_VexNotAffectedVulnAssessmentRelationship"}
KEY = {"type": "cryptographic-asset", "name": "signing key"}
LIBRARY = {"type": "library", "name": "requests"}


def example(name: str) -> dict[str, Any]:
    """The document that cosign signed: a VEX and a CBOM of CycloneDX/bom-examples."""
    envelope = json.loads((SIGNED / name).read_text(encoding="utf-8"))["dsseEnvelope"]
    document: dict[str, Any] = json.loads(base64.b64decode(envelope["payload"]))["predicate"]
    return document


def _collect(directory: Path, document: dict[str, Any]) -> NormalizedEvidence:
    (directory / "bom.cdx.json").write_text(json.dumps(document), encoding="utf-8")
    release = ReleaseContext(release_id="1.0.0", commit_sha="abcdef1234567890")
    report = LocalArtifactCollector(
        release, artifacts_dirs=[directory], artifact_root=directory
    ).collect()
    assert report.errors == []
    (record,) = report.evidence
    return record


@pytest.mark.parametrize(
    ("document", "components"),
    [
        (example("vex.sigstore.json"), 0),
        (example("cbom.sigstore.json"), 5),
        ({**CYCLONEDX, "vulnerabilities": VULNERABILITIES, "components": []}, 0),
        ({**CYCLONEDX, "metadata": {"component": KEY}}, 0),
        ({**CYCLONEDX, "declarations": {"claims": [{}]}}, 0),
        ({**SPDX_3, "@graph": [ASSESSMENT]}, 0),
    ],
    ids=["vex", "cbom", "vex-with-an-empty-list", "cbom-of-one-key", "declaration", "spdx-3-vex"],
)
def test_a_document_that_lists_no_software_is_recorded_and_does_not_count(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, document: dict[str, Any], components: int
) -> None:
    with caplog.at_level(logging.WARNING):
        record = _collect(tmp_path, document)
    assert record.evidence_type is EvidenceType.SBOM
    assert record.status is EvidenceStatus.UNKNOWN
    assert record.findings_count == {"components": components}
    assert f" document with {components} components (spec " in (record.summary or "")
    assert (record.summary or "").endswith(
        "It is a VEX, a CBOM or a declaration and lists no software, so it does not count as an SBOM"
    )
    assert [r.getMessage() for r in caplog.records] == [f"bom.cdx.json: {record.summary}"]


@pytest.mark.parametrize(
    "document",
    [
        {**CYCLONEDX, "components": [LIBRARY]},
        {**CYCLONEDX, "components": []},
        {**CYCLONEDX, "components": [LIBRARY], "vulnerabilities": VULNERABILITIES},
        {**CYCLONEDX, "components": [LIBRARY, KEY]},
        {**CYCLONEDX, "components": [LIBRARY], "declarations": {"claims": [{}]}},
        {**CYCLONEDX, "services": [{"name": "api"}], "vulnerabilities": VULNERABILITIES},
        {**SPDX_2, "packages": []},
        {**SPDX_2, "packages": [{"name": "requests"}], "vulnerabilities": VULNERABILITIES},
        {**SPDX_3, "@graph": [ASSESSMENT, {"type": "software_Package"}]},
    ],
    ids=[
        "sbom",
        "sbom-of-an-empty-project",
        "sbom-with-vulnerabilities",
        "cbom-with-libraries",
        "sbom-with-declarations",
        "services",
        "spdx-2-of-an-empty-project",
        "spdx-2-with-an-extra-key",
        "spdx-3-sbom-with-vex",
    ],
)
def test_an_sbom_counts_as_before(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, document: dict[str, Any]
) -> None:
    with caplog.at_level(logging.WARNING):
        record = _collect(tmp_path, document)
    assert record.status is EvidenceStatus.GENERATED
    assert " SBOM with " in (record.summary or "")
    assert caplog.text == ""


def test_the_cves_and_the_analyses_of_a_vex_stay_in_its_record(tmp_path: Path) -> None:
    record = _collect(tmp_path, {**CYCLONEDX, "vulnerabilities": VULNERABILITIES})
    assert record.cve_ids == ["CVE-2021-44228"]
    assert [a["state"] for a in record.metadata["sbom_vex_analyses"]] == ["exploitable"]
