"""``run`` with a release that ships its SBOM only inside an attestation."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from evidence_collector.cli.main import app

REAL = Path("tests/fixtures/real/cosign")


def _run(sample_release_root: Path, tmp_path: Path, sbom: str) -> tuple[int, str]:
    """The sample release with its SBOM replaced by the capture ``sbom``."""
    shutil.copytree(sample_release_root, tmp_path, dirs_exist_ok=True)
    artifacts = tmp_path / "artifacts"
    (artifacts / "sbom.cdx.json").unlink()
    shutil.copy(REAL / sbom, artifacts)
    result = CliRunner().invoke(
        app,
        [
            "run",
            "--application",
            "payments-api",
            "--repository",
            "acme/payments-api",
            "--release-id",
            "2026.04.10",
            "--commit-sha",
            "abcdef1234567890",
            "--artifacts-dir",
            str(artifacts),
            "--attestations-dir",
            str(tmp_path / "attestations"),
            "--artifact-root",
            str(tmp_path),
            "--output-dir",
            str(tmp_path / "out"),
        ],
    )
    bundle = json.loads((tmp_path / "out" / "bundle.json").read_text(encoding="utf-8"))
    return result.exit_code, bundle["summary"]["release_status"]


@pytest.mark.integration
@pytest.mark.parametrize(
    ("sbom", "expected"),
    [
        ("sbom.cdx.sigstore.json", (0, "ready")),
        ("registry.jsonl", (0, "ready")),
        ("vex.sigstore.json", (2, "not_ready")),
        ("cbom.sigstore.json", (2, "not_ready")),
        ("tag-value.statement.json", (2, "not_ready")),
    ],
)
def test_verdict_of_a_release_with_only_a_signed_sbom(
    sample_release_root: Path, tmp_path: Path, sbom: str, expected: tuple[int, str]
) -> None:
    assert _run(sample_release_root, tmp_path, sbom) == expected


@pytest.mark.integration
def test_the_bundle_of_such_a_release_verifies(sample_release_root: Path, tmp_path: Path) -> None:
    _run(sample_release_root, tmp_path, "sbom.cdx.sigstore.json")
    result = CliRunner().invoke(
        app,
        [
            "verify",
            str(tmp_path / "out" / "bundle.json"),
            "--consistency",
            "--artifact-root",
            str(tmp_path),
        ],
    )
    assert result.exit_code == 0, result.output
