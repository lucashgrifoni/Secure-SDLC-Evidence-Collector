"""The reports and the OSCAL catalog depend on the bundle or the catalog, and on nothing else."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from evidence_collector.domain.models import EvidenceBundle
from evidence_collector.exporters.html import bundle_to_html
from evidence_collector.exporters.markdown import bundle_to_markdown
from tests.conftest import Cli

_SAMPLE = Path("examples/sample_release")
_IDENTITY = [
    *("--application", "payments-api", "--repository", "acme/payments-api"),
    *("--release-id", "2026.04.10", "--commit-sha", "abcdef1234567890"),
]


@pytest.fixture
def written(cli: Cli, tmp_path: Path) -> Path:
    code, _, err = cli(
        "run",
        *_IDENTITY,
        *("--artifacts-dir", _SAMPLE / "artifacts", "--attestations-dir", _SAMPLE / "attestations"),
        *("--output-dir", tmp_path),
    )
    assert code == 0, err
    return tmp_path


def _load(folder: Path) -> EvidenceBundle:
    return EvidenceBundle.model_validate_json((folder / "bundle.json").read_text("utf-8"))


@pytest.mark.integration
def test_the_reports_can_be_rendered_again_from_the_bundle(written: Path) -> None:
    """bundle.json sorts its keys, so a report with the order of a dict changed when re-rendered."""
    bundle = _load(written)

    assert bundle_to_markdown(bundle) == (written / "report.md").read_text("utf-8")
    assert bundle_to_html(bundle) == (written / "summary.html").read_text("utf-8")


@pytest.mark.integration
def test_the_counts_have_one_order_in_both_reports(written: Path) -> None:
    bundle = _load(written)
    counts = {"zeta": 9, "low": 4, "alpha": 8, "info": 5, "high": 2, "medium": 3, "critical": 1}
    first = bundle.evidence[0].model_copy(update={"findings_count": counts})
    changed = bundle.model_copy(update={"evidence": [first, *bundle.evidence[1:]]})

    assert (
        "critical=1 · high=2 · medium=3 · low=4 · info=5 · alpha=8 · zeta=9"
        in bundle_to_markdown(changed)
    )
    assert "1 critical · 2 high · 3 medium · 4 low · 5 info · 8 alpha · 9 zeta" in bundle_to_html(
        changed
    )


def _catalog(cli: Cli, output: Path, *options: str | Path) -> dict[str, Any]:
    code, _, err = cli("oscal", *options, "--output", output)
    assert code == 0, err
    metadata: dict[str, Any] = json.loads(output.read_text("utf-8"))["catalog"]["metadata"]
    return metadata


@pytest.mark.integration
def test_the_oscal_catalog_names_its_source_as_the_bundle_does(
    cli: Cli, written: Path, tmp_path: Path
) -> None:
    used = _load(written).catalog
    assert used is not None

    metadata = _catalog(cli, tmp_path / "catalog.json")

    props = {prop["name"]: prop["value"] for prop in metadata["props"]}
    assert (props["catalog_origin"], props["catalog_name"]) == (used.origin, used.name)
    assert props["catalog_sha256"] == used.sha256


@pytest.mark.integration
def test_the_oscal_catalog_is_the_same_file_with_a_fixed_date(
    cli: Cli, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1766448000")

    metadata = _catalog(cli, tmp_path / "first.json")
    _catalog(cli, tmp_path / "second.json")

    assert metadata["last-modified"] == "2025-12-23T00:00:00.000+00:00"
    assert (tmp_path / "first.json").read_bytes() == (tmp_path / "second.json").read_bytes()


@pytest.mark.integration
@pytest.mark.parametrize("value", ["", "yesterday", "9" * 30])
def test_a_date_that_cannot_be_used_does_not_stop_the_export(
    cli: Cli, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    monkeypatch.setenv("SOURCE_DATE_EPOCH", value)

    metadata = _catalog(cli, tmp_path / "catalog.json")

    assert metadata["last-modified"] > "2026"
