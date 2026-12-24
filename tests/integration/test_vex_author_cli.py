"""``vex --author``: who answers for the document, and what the command says without it."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from tests.conftest import Cli

_IDENTITY = [
    *("--application", "payments-api", "--repository", "acme/payments-api"),
    *("--release-id", "2026.04.10", "--commit-sha", "abcdef1234567890"),
]
_COLLECTOR = "secure-sdlc-evidence-collector"
_ACME = "Acme PSIRT <psirt@acme.example>"
_WARNING = "The author of this document is the collector"


@pytest.fixture
def bundle(cli: Cli, tmp_path: Path, sample_release_root: Path) -> Path:
    artifacts = sample_release_root / "artifacts"
    _, _, err = cli("run", *_IDENTITY, "--artifacts-dir", artifacts, "--output-dir", tmp_path)
    assert (tmp_path / "bundle.json").is_file(), err
    return tmp_path / "bundle.json"


@pytest.fixture
def supplier(tmp_path: Path) -> Path:
    """A supplier's document about this release. It has an author of its own."""
    document = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://supplier.example/vex/1",
        "author": "Supplier",
        "timestamp": "2026-04-01T00:00:00Z",
        "version": 1,
        "statements": [
            {
                "vulnerability": {"name": "CVE-2024-12345"},
                "products": [{"@id": "pkg:generic/acme/payments-api@2026.04.10"}],
                "status": "fixed",
            }
        ],
    }
    path = tmp_path / "supplier.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _vex(cli: Cli, bundle: Path, *options: str | Path) -> dict[str, Any]:
    output = bundle.parent / "openvex.json"
    code, _, err = cli("vex", bundle, "--output", output, *options)
    assert code == 0, err
    document: dict[str, Any] = json.loads(output.read_text("utf-8"))
    return document


@pytest.mark.integration
def test_the_document_names_the_author_and_the_tool_apart(cli: Cli, bundle: Path) -> None:
    named, unnamed = _vex(cli, bundle, "--author", _ACME), _vex(cli, bundle)

    assert named["author"] == _ACME
    assert unnamed["author"] == _COLLECTOR
    assert named | {"author": "", "@id": ""} == unnamed | {"author": "", "@id": ""}


@pytest.mark.integration
def test_the_author_answers_for_the_consumed_statements_too(
    cli: Cli, bundle: Path, supplier: Path
) -> None:
    document = _vex(cli, bundle, "--consume", supplier, "--author", _ACME)

    assert document["author"] == _ACME
    assert "fixed" in {statement["status"] for statement in document["statements"]}


@pytest.mark.integration
def test_two_authors_never_share_an_id(cli: Cli, bundle: Path, supplier: Path) -> None:
    merges: list[list[str | Path]] = [[], ["--consume", supplier]]
    authors = [[], ["--author", "Acme"], ["--author", "acme"], ["--author", "Acme Inc"]]
    ids = [_vex(cli, bundle, *merge, *author)["@id"] for merge in merges for author in authors]

    assert len(set(ids)) == len(ids)
    assert _vex(cli, bundle, "--author", "Acme")["@id"] == ids[1]


@pytest.mark.integration
@pytest.mark.parametrize("merge", [False, True])
def test_two_versions_never_share_the_id_of_an_authored_document(
    cli: Cli, bundle: Path, supplier: Path, monkeypatch: pytest.MonkeyPatch, merge: bool
) -> None:
    """`tooling` has the version of the collector, so the two documents differ."""
    options: list[str | Path] = ["--author", _ACME]
    if merge:
        options += ["--consume", supplier]
    before = _vex(cli, bundle, *options)
    monkeypatch.setattr("evidence_collector.exporters.vex.__version__", "99.0.0")
    after = _vex(cli, bundle, *options)

    assert before["tooling"] != after["tooling"]
    assert before["@id"] != after["@id"]


@pytest.mark.integration
def test_the_name_of_the_collector_gives_the_document_of_no_author(cli: Cli, bundle: Path) -> None:
    output = bundle.parent / "openvex.json"
    _vex(cli, bundle)
    unnamed = output.read_bytes()

    code, _, err = cli("vex", bundle, "--output", output, "--author", _COLLECTOR)

    assert code == 0
    assert _WARNING in err
    assert output.read_bytes() == unnamed


@pytest.mark.integration
def test_a_document_without_an_author_says_so_and_still_exits_zero(cli: Cli, bundle: Path) -> None:
    command = ("vex", bundle, "--output", bundle.parent / "openvex.json")

    code, out, err = cli(*command)
    assert code == 0
    assert _WARNING in err
    assert "--author" in err
    assert _WARNING not in out

    code, out, err = cli("--json-logs", *command)
    assert (code, err) == (0, "")
    [warning] = json.loads(out)["warnings"]
    assert _WARNING in warning


@pytest.mark.integration
def test_a_document_with_an_author_has_no_warning(cli: Cli, bundle: Path) -> None:
    command = ("vex", bundle, "--output", bundle.parent / "openvex.json", "--author", _ACME)

    code, _, err = cli(*command)
    assert (code, err) == (0, "")

    code, out, err = cli("--json-logs", *command)
    assert (code, err) == (0, "")
    assert "warnings" not in json.loads(out)


@pytest.mark.integration
@pytest.mark.parametrize(
    ("value", "reason"),
    [
        ("", "must name an individual or an organization; got ''"),
        (" \t\r\n", "must name an individual or an organization; got ''"),
        ("[/]", "must name an individual or an organization; got '[/]'"),
        ("Acme\nInc", "plain text on one line; it has U+000A"),
        ("Acme\tInc", "plain text on one line; it has U+0009"),
        ("\x1b[31mAcme", "plain text on one line; it has U+001B"),
        ("\ufeffAcme", "plain text on one line; it has U+FEFF"),
        ("\u200b", "plain text on one line; it has U+200B"),
        ("Acme\u200f", "plain text on one line; it has U+200F"),
        ("Acme\u202eInc", "plain text on one line; it has U+202E"),
        ("Acme\U000e0041", "plain text on one line; it has U+E0041"),
        ("Acme\u2028Inc", "plain text on one line; it has U+2028"),
        ("Acme\u2029Inc", "plain text on one line; it has U+2029"),
        ("Acme\ue000", "plain text on one line; it has U+E000"),
        ("Caf\udce9", "plain text on one line; it has U+DCE9"),
        ("a" * 201, "at most 200 characters; got 201"),
    ],
)
def test_an_author_that_is_no_name_is_refused(
    cli: Cli, bundle: Path, value: str, reason: str
) -> None:
    output = bundle.parent / "refused.json"
    command = ("vex", bundle, "--output", output, "--author", value)

    code, out, err = cli(*command)
    assert (code, out) == (3, "")
    assert reason in err

    code, out, err = cli("--json-logs", *command)
    assert (code, err) == (3, "")
    event = json.loads(out)
    assert event["event"] == "command_failed"
    assert reason in event["reason"]
    assert not output.exists()


@pytest.mark.integration
@pytest.mark.parametrize(
    "value",
    [
        "a" * 200,
        "https://acme.example/security",
        "Soci\u00e9t\u00e9\u00a0G\u00e9n\u00e9rale",
        "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645",
        "\U0001f469\u200d\U0001f4bb Ltd",
        "[red]Acme[/x]",
        "Acme ##[team]",
    ],
)
def test_a_name_in_any_script_is_written_as_it_is(cli: Cli, bundle: Path, value: str) -> None:
    assert _vex(cli, bundle, "--author", f"  {value}\r\n")["author"] == value
