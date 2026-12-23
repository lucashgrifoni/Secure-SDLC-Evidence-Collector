"""Every document made from a bundle names the digest that ``verify`` prints for it."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from evidence_collector import __version__
from tests.conftest import Cli

_SAMPLE = Path("examples/sample_release")


def _oscal(document: Any) -> Any:
    props = document["assessment-results"]["metadata"]["props"]
    return {prop["name"]: prop["value"] for prop in props}["bundle_sha256"]


_EXPORTS: dict[str, tuple[tuple[str, ...], Callable[[Any], Any]]] = {
    "oscal": (("--kind", "assessment-results", "--bundle"), _oscal),
    "sarif": ((), lambda document: document["runs"][0]["properties"]["bundleSha256"]),
    "guac": ((), lambda document: document["bundle_sha256"]),
    "statement": ((), lambda document: document["subject"][0]["digest"]["sha256"]),
}


@pytest.fixture
def bundle(cli: Cli, tmp_path: Path) -> Path:
    code, _, err = cli(
        "run",
        *("--application", "payments-api", "--repository", "acme/payments-api"),
        *("--release-id", "2026.04.10", "--commit-sha", "abcdef1234567890"),
        *("--artifacts-dir", _SAMPLE / "artifacts", "--output-dir", tmp_path / "out"),
    )
    assert code in (0, 2), err
    return tmp_path / "out" / "bundle.json"


def _export(cli: Cli, tmp_path: Path, command: str, *options: str | Path) -> Any:
    output = tmp_path / f"{command}.json"
    code, _, err = cli(command, *options, "--output", output)
    assert code == 0, err
    return json.loads(output.read_text("utf-8"))


@pytest.mark.integration
@pytest.mark.parametrize("command", _EXPORTS)
def test_the_export_names_the_digest(cli: Cli, tmp_path: Path, bundle: Path, command: str) -> None:
    options, digest_of = _EXPORTS[command]
    digest = cli("verify", bundle)[1].strip()

    document = _export(cli, tmp_path, command, *options, bundle)

    assert digest_of(document) == digest


@pytest.mark.integration
def test_the_vex_document_names_the_tool_and_the_digest(
    cli: Cli, tmp_path: Path, bundle: Path
) -> None:
    digest = cli("verify", bundle)[1].strip()

    document = _export(cli, tmp_path, "vex", bundle)

    assert document["tooling"] == (
        f"secure-sdlc-evidence-collector {__version__}, from the bundle sha256:{digest}"
    )
