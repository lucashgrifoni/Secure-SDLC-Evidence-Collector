"""The user can tell which catalog decided the verdict, the bundled one or a file."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest

from evidence_collector.controls import catalog as catalog_module
from evidence_collector.controls import load_catalog
from tests.conftest import Cli

_NAMED = "catalog-ssdf-1.2.yaml"
_IDENTITY = [
    "--application",
    "payments-api",
    "--repository",
    "acme/payments-api",
    "--release-id",
    "1.0.0",
    "--commit-sha",
    "abcdef1234567890",
]
_OWN = """controls:
  - control_id: ORG-ONLY
    framework: ORG_INTERNAL
    name: Only control
    description: Nothing much
    criticality: low
    required_evidence_types: [sbom]
"""


@pytest.fixture(autouse=True)
def _folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)


def _ids(name: str) -> list[str]:
    return [control.control_id for control in load_catalog(name)]


def test_the_documented_name_of_a_bundled_catalog_gives_no_warning(
    caplog: pytest.LogCaptureFixture,
) -> None:
    assert "SSDF-PW.7" in _ids(_NAMED)
    assert caplog.records == []


def test_a_file_that_takes_the_place_of_a_bundled_catalog_is_reported(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    (tmp_path / _NAMED).write_text(_OWN, encoding="utf-8")

    assert _ids(_NAMED) == ["ORG-ONLY"]
    assert [record.levelno for record in caplog.records] == [logging.WARNING]
    assert f"./{_NAMED}" in caplog.text
    assert "bundled catalog" in caplog.text


def test_a_file_with_the_short_name_of_a_bundled_catalog_is_reported(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    (tmp_path / "catalog-ai").write_text(_OWN, encoding="utf-8")

    assert _ids("catalog-ai") == ["ORG-ONLY"]
    assert "./catalog-ai" in caplog.text


@pytest.mark.parametrize("given", ["Catalog.yaml", "CATALOG", "Catalog-AI.yaml"])
def test_a_name_that_only_the_file_system_accepts_is_reported(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, given: str
) -> None:
    """Windows opens the bundled `catalog.yaml` for `Catalog.yaml`, a likely file of one's own."""
    bundled = catalog_module.bundled_catalog_path
    monkeypatch.setattr(catalog_module, "bundled_catalog_path", lambda name: bundled(name.lower()))

    assert "ORG-ONLY" not in _ids(given)
    assert "BUNDLED catalog" in caplog.text


@pytest.mark.parametrize("given", [f"./{_NAMED}", "catalog.yaml", "sub/catalog-ai.yaml"])
def test_a_file_the_user_points_at_gives_no_warning(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, given: str
) -> None:
    """`catalog.yaml` is the likeliest name for a catalog of one's own."""
    (tmp_path / "sub").mkdir()
    (tmp_path / given).write_text(_OWN, encoding="utf-8")

    assert _ids(given) == ["ORG-ONLY"]
    assert caplog.records == []


def _run(cli: Cli, *options: str, json_logs: bool = False) -> str:
    root = ["--json-logs"] if json_logs else []
    (Path("in")).mkdir(exist_ok=True)
    code, out, err = cli(
        *root, "run", *_IDENTITY, "--artifacts-dir", "in", "--output-dir", "out", *options
    )
    assert code != 3, err
    return out


@pytest.mark.integration
def test_the_summary_names_a_catalog_that_is_not_the_default(cli: Cli, tmp_path: Path) -> None:
    (tmp_path / "catalog.yaml").write_text(_OWN, encoding="utf-8")

    own, bundled = _run(cli, "--catalog", "catalog.yaml"), _run(cli, "--catalog", _NAMED)

    assert "custom catalog.yaml (sha256 " in own
    assert f"builtin {_NAMED} (sha256 " in bundled


@pytest.mark.integration
def test_the_summary_of_the_default_catalog_has_no_such_row(cli: Cli) -> None:
    out = _run(cli)

    assert "Evidence count" in out
    assert "catalog" not in out.lower()


@pytest.mark.integration
@pytest.mark.parametrize(
    ("options", "name", "origin"),
    [
        ([], "catalog.yaml", "builtin"),
        (["--catalog", _NAMED], _NAMED, "builtin"),
        (["--catalog", "own.yaml"], "own.yaml", "custom"),
    ],
    ids=["default", "bundled", "own"],
)
def test_the_gate_event_says_which_catalog_it_was(
    cli: Cli, tmp_path: Path, options: list[str], name: str, origin: str
) -> None:
    (tmp_path / "own.yaml").write_text(_OWN, encoding="utf-8")

    events = [json.loads(line) for line in _run(cli, *options, json_logs=True).splitlines()]

    built = next(event for event in events if event["event"] == "bundle_built")
    assert (built["catalog"], built["catalog_origin"]) == (name, origin)
