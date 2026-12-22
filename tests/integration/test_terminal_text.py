"""Text from an input reaches the terminal as text: it moves no cursor and runs no command.

A CI runner executes part of what a step prints: `::error::` at the start of a
line in GitHub Actions, `##[error]` anywhere in a line there, and `##vso[...]`
in Azure DevOps. A value could forge an annotation, set a variable or stop the
log with it.
"""

from __future__ import annotations

import io
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
from rich.console import Console

from evidence_collector.application.compare import compare_bundles
from evidence_collector.cli._compare_view import render_compare_view
from evidence_collector.cli._theme import install
from evidence_collector.domain.models import EvidenceBundle
from tests.conftest import Cli

pytestmark = pytest.mark.integration

_SAMPLE = Path("examples/sample_release").resolve()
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
# Forge an annotation, clear the line, print in green, end the line, hide a value,
# set an output and a variable, reverse the text.
_HOSTILE = (
    "::error::E\x1b[2K\x1b[32mready\x9b0m\n::add-mask::x\r"
    "##[set-output name=s]##vso[task.x]\u202egpj"
)
_SHOWN = (
    r":error::E\x1b[2K\x1b[32mready\x9b0m\n::add-mask::x\r"
    r"\x23#[set-output name=s]\x23#vso[task.x]\u202egpj"
)
_CONTROL = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]")
_COMMAND = re.compile(r"^\s*::[a-z-]+( |::)|##[a-z]*\[", re.MULTILINE | re.IGNORECASE)


def _run(*args: str | Path, columns: int = 1000) -> str:
    """Everything the command prints, as the terminal gets it."""
    done = subprocess.run(
        [sys.executable, "-m", "evidence_collector.cli.main", *map(str, args)],
        capture_output=True,
        check=False,
        env={**os.environ, "COLUMNS": str(columns), "NO_COLOR": "1"},
    )
    return (done.stdout + done.stderr).decode("utf-8").replace("\r\n", "\n")


def _assert_neutral(output: str) -> None:
    assert _CONTROL.findall(output) == []
    assert _COMMAND.findall(output) == []


def _waiver(directory: Path, exception_id: str, approver: str = "lead\x1b[5m") -> Path:
    directory.mkdir(exist_ok=True)
    waiver = {
        "exception_id": exception_id,
        "control_id": "ORG\x1b[31m\n::error::x",
        "approver": approver,
        "approved_at": "2026-01-01T00:00:00Z",
        "expires_at": "2099-01-01T00:00:00Z",
        "justification": "Reviewed outside the repository.",
    }
    path = directory / "waiver.json"
    path.write_text(json.dumps(waiver), encoding="utf-8")
    return path


@pytest.mark.parametrize("command", ["run", "list", "validate"])
def test_a_waiver_field_is_text(tmp_path: Path, command: str) -> None:
    waiver = _waiver(tmp_path / "waivers", _HOSTILE)
    commands: dict[str, list[str | Path]] = {
        "run": ["run", *_IDENTITY, "--exceptions-dir", waiver.parent, "--output-dir", tmp_path],
        "list": ["exceptions", "list", waiver.parent],
        "validate": ["exceptions", "validate", waiver],
    }

    output = _run(*commands[command])

    assert _SHOWN in output
    _assert_neutral(output)


@pytest.mark.parametrize(
    "command",
    ["::error::forged", "::error\tfile=a::forged", "::error forged"],
    ids=["plain", "tab", "closed-by-another-value"],
)
def test_a_wrapped_line_starts_with_no_command(
    cli: Cli, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    """A long line is wrapped at 80 columns, so the text decides where the next one starts.

    Rich prints spaces for a tab, which end the name of a command, and the second
    `::` can come from the text that follows the value.
    """
    monkeypatch.setenv("COLUMNS", "80")
    printed = []
    for width in range(80):
        waiver = _waiver(tmp_path / "waivers", "EXC-1", f"{'x' * width} {command}")
        printed.append(cli("exceptions", "validate", waiver)[1])

    assert all("forged" in output for output in printed)
    _assert_neutral("\n".join(printed))


@pytest.mark.parametrize("command", ["run", "collect"])
def test_a_collection_warning_is_text(tmp_path: Path, command: str) -> None:
    """The parser message names the unknown key of the attestation."""
    attestations = tmp_path / "attestations"
    attestations.mkdir()
    attestation = {
        "evidence_type": "rollback_plan",
        "producer": "a",
        "subject_ref": "a",
        _HOSTILE: 1,
    }
    (attestations / "a.json").write_text(json.dumps(attestation), encoding="utf-8")
    inputs: list[str | Path] = ["--attestations-dir", attestations]
    commands: dict[str, list[str | Path]] = {
        "run": ["run", *_IDENTITY, *inputs, "--output-dir", tmp_path / "out"],
        "collect": ["collect", *_IDENTITY[4:], *inputs, "--output", tmp_path / "all.json"],
    }

    output = _run(*commands[command])

    assert _SHOWN in output
    _assert_neutral(output)


def test_a_log_line_is_text(tmp_path: Path) -> None:
    """A SARIF run that is skipped is named in the log, with the file it came from."""
    report = json.loads((_SAMPLE / "artifacts" / "semgrep.sarif").read_text(encoding="utf-8"))
    skipped = json.loads(json.dumps(report["runs"][0]))
    skipped["tool"]["driver"]["name"] = f"Scorecard {_HOSTILE}"
    report["runs"].append(skipped)
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    (artifacts / "merged.sarif").write_text(json.dumps(report), encoding="utf-8")

    output = _run("run", *_IDENTITY, "--artifacts-dir", artifacts, "--output-dir", tmp_path / "out")

    assert "Skipped SARIF run(s)" in output
    assert f"Scorecard :{_SHOWN}" in output
    _assert_neutral(output)


@pytest.mark.parametrize("options", [[], ["--verbose"]], ids=["message", "traceback"])
def test_an_error_is_text(tmp_path: Path, options: list[str]) -> None:
    catalog = tmp_path / "own.yaml"
    catalog.write_text(json.dumps({"controls": [{_HOSTILE: "x"}]}), encoding="utf-8")

    output = _run(*options, "controls", "--catalog", catalog)

    assert r":error::E\x1b[2K" in output
    assert ("Traceback" in output) is bool(options)
    _assert_neutral(output)


def test_a_control_id_is_text(tmp_path: Path) -> None:
    catalog = tmp_path / "own.yaml"
    control = {
        "control_id": f"[bold]{_HOSTILE}",
        "framework": "ORG_INTERNAL",
        "name": "n",
        "description": "d",
        "criticality": "high",
        "required_evidence_types": ["sbom"],
    }
    catalog.write_text(json.dumps({"controls": [control]}), encoding="utf-8")

    output = _run("controls", "--catalog", catalog)

    assert f"[bold]:{_SHOWN}" in output
    _assert_neutral(output)


def test_the_comparison_view_shows_control_ids_as_text(cli: Cli, tmp_path: Path) -> None:
    cli("run", *_IDENTITY, "--artifacts-dir", _SAMPLE / "artifacts", "--output-dir", tmp_path)
    document = json.loads((tmp_path / "bundle.json").read_text(encoding="utf-8"))
    document["control_evaluations"][0]["control_id"] = _HOSTILE
    bundle = EvidenceBundle.model_validate(document)
    printed = io.StringIO()
    console = install(Console(file=printed, width=1000))

    render_compare_view(console, bundle, bundle, compare_bundles(bundle, bundle))

    assert _SHOWN in printed.getvalue()
    _assert_neutral(printed.getvalue())


@pytest.mark.skipif(os.name == "nt", reason="Windows allows no control character in a file name")
def test_a_file_name_is_text(tmp_path: Path) -> None:
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    (artifacts / f"{_HOSTILE}.txt").write_text("notes", encoding="utf-8")

    output = _run("run", *_IDENTITY, "--artifacts-dir", artifacts, "--output-dir", tmp_path / "out")

    assert _SHOWN in output
    _assert_neutral(output)


def test_a_json_line_is_neutral_and_keeps_the_value(tmp_path: Path) -> None:
    """The runners read `##[...]` and `##vso[...]` inside a JSON line too."""
    waiver = _waiver(tmp_path / "waivers", _HOSTILE)

    output = _run("--json-logs", "exceptions", "list", waiver.parent)

    _assert_neutral(output)
    listed = json.loads(output.splitlines()[0])
    assert listed["exception"]["exception_id"] == _HOSTILE


def test_an_emoji_code_is_shown_as_written(cli: Cli, tmp_path: Path) -> None:
    waiver = _waiver(tmp_path / "waivers", "EXC:key:1")

    _, listed, _ = cli("exceptions", "validate", waiver)
    _, _, refused = cli("verify", tmp_path / "a:key:b.json")

    assert "EXC:key:1" in listed
    assert "a:key:b.json" in refused


@pytest.mark.parametrize(
    "command",
    ["run", "collect", "sarif", "statement", "guac", "vex", "enrich", "oscal", "schema"],
)
def test_a_path_with_brackets_is_printed_whole(cli: Cli, tmp_path: Path, command: str) -> None:
    """Rich reads `[red]` as a style and drops it from the text."""
    folder = tmp_path / "out[red]"
    folder.mkdir()
    bundle = tmp_path / "bundle.json"
    cli("run", *_IDENTITY, "--artifacts-dir", _SAMPLE / "artifacts", "--output-dir", tmp_path)
    kev = tmp_path / "kev.json"
    kev.write_text(json.dumps({"vulnerabilities": [{"cveID": "CVE-2021-44228"}]}), "utf-8")
    output: list[str | Path] = ["--output", folder / "x.json"]
    options: dict[str, list[str | Path]] = {
        "run": [*_IDENTITY, "--artifacts-dir", _SAMPLE / "artifacts", "--output-dir", folder],
        "collect": [*_IDENTITY[4:], "--artifacts-dir", _SAMPLE / "artifacts", *output],
        "enrich": [bundle, "--kev-feed", kev, *output],
        "oscal": ["--kind", "catalog", *output],
        "schema": output,
    }

    _, out, err = cli(command, *options.get(command, [bundle, *output]))

    assert "out[red]" in "".join(out.split()), err
