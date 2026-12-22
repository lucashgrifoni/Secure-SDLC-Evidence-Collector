"""The output says when it records absolute local paths.

``--artifacts-dir`` with an absolute path and no ``--artifact-root`` writes the
full path of every file into the bundle and the report: the user name, the
client folder, the mount point. The flag that avoids it was documented, but
nothing pointed at it from the run that needed it.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from evidence_collector.cli.main import app

_RELEASE = ["--release-id", "2026.04.10", "--commit-sha", "abcdef1234567890"]
_IDENTITY = ["--application", "payments-api", "--repository", "acme/payments-api"]
_ADVICE = "Pass --artifact-root"


@pytest.fixture
def workspace(tmp_path: Path, sample_release_root: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    for name in ("artifacts", "attestations"):
        shutil.copytree(sample_release_root / name, tmp_path / name)
    monkeypatch.chdir(tmp_path)
    return tmp_path


def _command(command: str, base: str, *extra: str) -> list[str]:
    folders = [
        "--artifacts-dir",
        f"{base}artifacts",
        "--attestations-dir",
        f"{base}attestations",
    ]
    if command == "run":
        return ["run", *_IDENTITY, *_RELEASE, *folders, "--output-dir", "out", *extra]
    return ["collect", *_RELEASE, *folders, "--output", "evidence.json", *extra]


def _invoke(args: list[str]) -> Any:
    return CliRunner(env={"COLUMNS": "300"}).invoke(app, args)


@pytest.mark.parametrize("command", ["run", "collect"])
def test_absolute_paths_without_a_root_are_pointed_out(command: str, workspace: Path) -> None:
    result = _invoke(_command(command, f"{workspace}/"))

    assert result.exit_code == 0, result.output
    assert "paths are recorded in full, for example" in result.output
    assert _ADVICE in result.output


@pytest.mark.parametrize("command", ["run", "collect"])
@pytest.mark.parametrize("root", ["given", "relative input"])
def test_relative_paths_need_no_warning(command: str, root: str, workspace: Path) -> None:
    args = (
        _command(command, f"{workspace}/", "--artifact-root", str(workspace))
        if root == "given"
        else _command(command, "")
    )

    result = _invoke(args)

    assert result.exit_code == 0, result.output
    assert _ADVICE not in result.output


@pytest.mark.parametrize("command", ["run", "collect"])
def test_the_ndjson_event_counts_them_and_shows_one(command: str, workspace: Path) -> None:
    result = _invoke(["--json-logs", *_command(command, f"{workspace}/")])

    events = [json.loads(line) for line in result.output.splitlines() if line.startswith("{")]
    (event,) = [e for e in events if e["event"] == "absolute_path_recorded"]
    output = workspace / ("out/bundle.json" if command == "run" else "evidence.json")
    recorded = {
        e["raw"]["artifact_path"]
        for e in json.loads(output.read_text(encoding="utf-8"))["evidence"]
    }
    assert event["count"] == len(recorded)
    assert event["example"] in recorded
    assert Path(event["example"]).is_absolute()


def test_the_path_of_an_unreadable_input_counts_too(workspace: Path) -> None:
    empty = workspace / "only-broken"
    empty.mkdir()
    (empty / "broken.json").write_text("{not json", encoding="utf-8")

    result = _invoke(
        ["run", *_IDENTITY, *_RELEASE, "--artifacts-dir", str(empty), "--output-dir", "out"]
    )

    assert "1 path is recorded in full" in result.output
    assert _ADVICE in result.output


def test_an_unreadable_waiver_is_covered_in_evaluate(workspace: Path) -> None:
    waivers = workspace / "exceptions"
    waivers.mkdir()
    (waivers / "w.yaml").write_text("exception_id: EXC-1\n", encoding="utf-8")
    assert _invoke(_command("collect", "")).exit_code == 0
    args = [
        "evaluate",
        "--evidence",
        "evidence.json",
        *_IDENTITY,
        *_RELEASE,
        "--output-dir",
        "out",
    ]

    result = _invoke([*args, "--exceptions-dir", str(waivers)])

    assert "1 path is recorded in full" in result.output
    assert _ADVICE not in _invoke([*args, "--exceptions-dir", "exceptions"]).output
