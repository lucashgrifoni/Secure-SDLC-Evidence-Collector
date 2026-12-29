"""``run`` and ``vex`` with a CycloneDX VEX where the SBOM of a release should be."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from evidence_collector.cli.main import app

VEX = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "vulnerabilities": [
        {"id": "CVE-2021-44228", "analysis": {"state": "exploitable"}},
        {
            "id": "CVE-2022-23305",
            "analysis": {"state": "not_affected", "justification": "code_not_reachable"},
        },
        {"id": "CVE-2024-3094"},
    ],
}
# The two controls of the default catalog that require an SBOM.
SBOM_CONTROLS = ("SSDF-PS.3", "SAMM-IMPL-SB-2")


def _run(
    sample_release_root: Path, directory: Path, *, keep_sbom: bool = False, waived: bool = False
) -> tuple[int, dict[str, Any]]:
    """The sample release with a VEX, with or without its SBOM and two waivers for that."""
    shutil.copytree(sample_release_root, directory, dirs_exist_ok=True)
    if not keep_sbom:
        (directory / "artifacts" / "sbom.cdx.json").unlink()
    (directory / "artifacts" / "vex.cdx.json").write_text(json.dumps(VEX), encoding="utf-8")
    waivers = directory / "waivers"
    waivers.mkdir()
    for control in SBOM_CONTROLS if waived else ():
        waiver = {
            "exception_id": f"EX-{control}",
            "control_id": control,
            "approver": "appsec@example.com",
            "approved_at": "2026-01-01T00:00:00Z",
            "expires_at": "2036-01-01T00:00:00Z",
            "justification": "The SBOM of this release is not available yet.",
        }
        (waivers / f"{control}.json").write_text(json.dumps(waiver), encoding="utf-8")
    options = {
        "--application": "payments-api",
        "--repository": "acme/payments-api",
        "--release-id": "2026.04.10",
        "--commit-sha": "abcdef1234567890",
        "--artifacts-dir": directory / "artifacts",
        "--attestations-dir": directory / "attestations",
        "--exceptions-dir": waivers,
        "--artifact-root": directory,
        "--output-dir": directory / "out",
    }
    arguments = [str(part) for option in options.items() for part in option]
    result = CliRunner().invoke(app, ["run", *arguments])
    bundle = json.loads((directory / "out" / "bundle.json").read_text(encoding="utf-8"))
    return result.exit_code, bundle["summary"]


@pytest.mark.integration
def test_a_vex_does_not_stand_in_for_the_sbom(sample_release_root: Path, tmp_path: Path) -> None:
    exit_code, summary = _run(sample_release_root, tmp_path)
    assert (exit_code, summary["release_status"]) == (2, "not_ready")
    assert summary["missing_critical_evidence"] == [f"{c}:sbom" for c in SBOM_CONTROLS]
    report = (tmp_path / "out" / "report.md").read_text(encoding="utf-8")
    assert "a VEX, a CBOM or a declaration and lists no software" in report


@pytest.mark.integration
def test_a_vex_next_to_the_sbom_changes_nothing(sample_release_root: Path, tmp_path: Path) -> None:
    exit_code, summary = _run(sample_release_root, tmp_path, keep_sbom=True)
    assert (exit_code, summary["release_status"]) == (0, "ready")


@pytest.mark.integration
@pytest.mark.parametrize(
    "release", [{}, {"keep_sbom": True}, {"waived": True}], ids=["no-sbom", "sbom", "waived"]
)
def test_the_vex_export_quotes_the_vex_and_not_the_waiver_of_the_sbom(
    sample_release_root: Path, tmp_path: Path, release: dict[str, bool]
) -> None:
    _, summary = _run(sample_release_root, tmp_path, **release)
    assert summary["controls_waived"] == (2 if "waived" in release else 0)
    output = tmp_path / "out.vex.json"
    bundle = str(tmp_path / "out" / "bundle.json")
    assert CliRunner().invoke(app, ["vex", bundle, "--output", str(output)]).exit_code == 0
    statements = json.loads(output.read_text(encoding="utf-8"))["statements"]
    status = {s["vulnerability"]["name"]: s["status"] for s in statements}
    assert {cve: status[cve] for cve in ("CVE-2021-44228", "CVE-2022-23305", "CVE-2024-3094")} == {
        "CVE-2021-44228": "affected",
        "CVE-2022-23305": "not_affected",
        "CVE-2024-3094": "under_investigation",
    }
    assert "EX-SSDF" not in output.read_text(encoding="utf-8")
