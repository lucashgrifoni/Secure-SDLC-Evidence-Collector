"""What a YAML file says decides the verdict, and one bad file does not end the run."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from tests.conftest import Cli

_SAMPLE = Path("examples/sample_release").resolve()
_RELEASE = ["--release-id", "2026.04.10", "--commit-sha", "abcdef1234567890"]
_IDENTITY = ["--application", "payments-api", "--repository", "acme/payments-api", *_RELEASE]
_CATALOG = """templates:
  blocking: &blocking
    framework: ORG_INTERNAL
    name: Threat model
    description: A threat model exists.
    criticality: critical
    required_evidence_types: [threat_model]
    recommended_evidence_types: []
  relaxed: &relaxed
    <<: *blocking
    criticality: medium
controls:
  - control_id: APP-1
    <<: [{order}]
"""


def _bundle(output: Path) -> dict[str, Any]:
    bundle: dict[str, Any] = json.loads((output / "bundle.json").read_text(encoding="utf-8"))
    return bundle


@pytest.mark.integration
@pytest.mark.parametrize(
    ("order", "status", "code"),
    [
        pytest.param("*blocking, *relaxed", "not_ready", 2, id="critical first"),
        pytest.param("*relaxed, *blocking", "conditional", 0, id="medium first"),
    ],
)
def test_the_first_template_of_a_control_decides_the_verdict(
    cli: Cli, tmp_path: Path, order: str, status: str, code: int
) -> None:
    catalog, artifacts = tmp_path / "catalog.yaml", tmp_path / "artifacts"
    catalog.write_text(_CATALOG.format(order=order), encoding="utf-8")
    artifacts.mkdir()
    inputs = ["--artifacts-dir", artifacts, "--catalog", catalog]

    assert cli("run", *_IDENTITY, *inputs, "--output-dir", tmp_path / "out")[0] == code

    assert _bundle(tmp_path / "out")["summary"]["release_status"] == status


@pytest.mark.integration
@pytest.mark.parametrize(
    "value",
    [
        pytest.param("0x" + "f" * 4000, id="hexadecimal"),
        pytest.param(":".join(["1"] * 60_000), id="base 60"),
        pytest.param(":".join(["1"] * 500) + ".5", id="base 60 with a fraction"),
    ],
)
def test_an_attestation_with_a_huge_number_is_listed_and_the_run_goes_on(
    cli: Cli, tmp_path: Path, value: str
) -> None:
    attestations = Path(shutil.copytree(_SAMPLE / "attestations", tmp_path / "attestations"))
    bad = attestations / "threat_model.yaml"
    text = bad.read_text(encoding="utf-8")
    bad.write_text(text.replace("metadata:\n", f"metadata:\n  note: {value}\n"), encoding="utf-8")
    inputs = ["--artifacts-dir", _SAMPLE / "artifacts", "--attestations-dir", attestations]

    code, out, err = cli("run", *_IDENTITY, *inputs, "--output-dir", tmp_path / "out")

    assert code == 0
    assert "threat_model.yaml" in out + err
    bundle = _bundle(tmp_path / "out")
    assert [Path(e["path"]).name for e in bundle["collection_errors"]] == [bad.name]
    assert bundle["summary"]["release_status"] == "conditional"
