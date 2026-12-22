"""A bad input is reported by the option or file the user gave, and by what to change."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from evidence_collector.cli import main as cli_main
from tests.conftest import Cli

_IDENTITY = {
    "--application": "payments-api",
    "--repository": "acme/payments-api",
    "--release-id": "1.0.0",
    "--commit-sha": "abcdef1234567890",
}
_SHA_FORMAT = "7 to 64 hexadecimal characters"


def _identity(**changes: str) -> list[str]:
    values = {**_IDENTITY, **{f"--{k.replace('_', '-')}": v for k, v in changes.items()}}
    return [part for pair in values.items() for part in pair]


@pytest.fixture
def evidence_dir(tmp_path: Path) -> Path:
    directory = tmp_path / "evidence"
    directory.mkdir()
    return directory


# ---------------------------------------------------------------------------
# --catalog
# ---------------------------------------------------------------------------

_CONTROL = "controls:\n  - control_id: ORG-1\n"
_CATALOGS = [
    pytest.param(_CONTROL.encode("utf-16"), "is UTF-16", id="utf-16"),
    pytest.param(b"controls: [\xff\xfe\xfa]", "Invalid text encoding in", id="not-text"),
    pytest.param(b"controls: " + b"[" * 5000, "nested too deeply", id="deep"),
    pytest.param(b"controls: [", "Invalid YAML in", id="syntax"),
    pytest.param(b"name: mine\n", "must contain a top-level 'controls' list", id="no-controls"),
    pytest.param(_CONTROL.encode(), "controls.0.framework: Field required", id="missing-field"),
]


@pytest.mark.integration
@pytest.mark.parametrize(("content", "reason"), _CATALOGS)
@pytest.mark.parametrize("command", ["controls", "oscal", "run"])
def test_a_catalog_that_cannot_be_used_is_named(
    cli: Cli, tmp_path: Path, evidence_dir: Path, command: str, content: bytes, reason: str
) -> None:
    catalog = tmp_path / "own-catalog.yaml"
    catalog.write_bytes(content)
    args = [command, "--catalog", catalog]
    if command == "run":
        args += [*_identity(), "--artifacts-dir", evidence_dir, "--output-dir", tmp_path / "out"]

    code, out, err = cli(*args)

    assert code == 3
    assert out == ""
    assert "own-catalog.yaml" in err
    assert reason in err
    assert "Error" not in err
    assert "Re-run as" not in err
    assert not (tmp_path / "out" / "bundle.json").exists()


@pytest.mark.integration
def test_the_failure_event_keeps_the_error_type_apart_from_the_reason(
    cli: Cli, tmp_path: Path
) -> None:
    catalog = tmp_path / "own-catalog.yaml"
    catalog.write_bytes(_CONTROL.encode("utf-16"))

    code, out, err = cli("--json-logs", "controls", "--catalog", catalog)

    event = json.loads(out)
    assert (code, err) == (3, "")
    assert event["event"] == "command_failed"
    assert event["error_type"] == "ParseError"
    assert event["reason"].startswith("File ")


# ---------------------------------------------------------------------------
# --commit-sha and the other values of the release
# ---------------------------------------------------------------------------


@pytest.mark.integration
@pytest.mark.parametrize("value", ["HEAD", "main-branch", "abc", "a" * 65])
@pytest.mark.parametrize("command", ["run", "evaluate", "bundle", "collect"])
def test_a_rejected_commit_sha_says_what_one_looks_like(
    cli: Cli, tmp_path: Path, evidence_dir: Path, command: str, value: str
) -> None:
    release = ["--release-id", "1.0.0", "--commit-sha", value]
    identity = _identity(commit_sha=value)
    evidence = tmp_path / "evidence.json"
    evidence.write_text("[]", encoding="utf-8")
    args = {
        "run": [*identity, "--artifacts-dir", evidence_dir],
        "evaluate": [*identity, "--evidence", evidence],
        "bundle": [*identity, "--evidence", evidence],
        "collect": [*release, "--artifacts-dir", evidence_dir, "--output", tmp_path / "all.json"],
    }[command]

    code, _, err = cli(command, *args)

    assert code == 3
    assert f"--commit-sha must be {_SHA_FORMAT}; got '{value}'" in err
    assert "ReleaseContext" not in err


@pytest.mark.integration
@pytest.mark.parametrize("command", ["run", "evaluate", "bundle", "collect"])
def test_the_help_says_what_a_commit_sha_looks_like(cli: Cli, command: str) -> None:
    code, out, _ = cli(command, "--help")

    assert code == 0
    assert _SHA_FORMAT in " ".join(out.replace("│", " ").split())


@pytest.mark.integration
@pytest.mark.parametrize(
    ("option", "value"),
    [
        ("application", ""),
        ("repository", ""),
        ("release-id", ""),
        ("release-id", "r" * 101),
        ("branch", ""),
        ("environment", ""),
        ("pipeline-run-id", "p" * 201),
        ("artifact-digest", "d" * 201),
    ],
)
def test_a_rejected_value_names_its_option(
    cli: Cli, evidence_dir: Path, option: str, value: str
) -> None:
    args = _identity(**{option.replace("-", "_"): value})

    code, _, err = cli("run", *args, "--artifacts-dir", evidence_dir)

    assert code == 3
    assert f"--{option}: String should have at" in err
    assert "Application" not in err
    assert "ReleaseContext" not in err


@pytest.mark.integration
def test_every_rejected_value_is_named_at_once(cli: Cli, evidence_dir: Path) -> None:
    args = _identity(release_id="", commit_sha="HEAD")

    _, _, err = cli("run", *args, "--artifacts-dir", evidence_dir)

    assert "--release-id: " in err
    assert "--commit-sha must be " in err


# ---------------------------------------------------------------------------
# Options of `run` that depend on another one
# ---------------------------------------------------------------------------


@pytest.mark.integration
@pytest.mark.parametrize(
    ("options", "reason"),
    [
        (["--fail-on", "bogus"], "--fail-on must be one of"),
        (["--risk-mode", "bogus"], "--risk-mode must be 'off' or 'epss-weighted'"),
        (["--profile", "bogus"], "--profile must be one of"),
        (["--fedramp-class", "B"], "--fedramp-class requires --profile fedramp-20x"),
        (["--profile", "fedramp-20x", "--fedramp-class", "Z"], "and a class A, B, C or D"),
        (["--cra-context", "context.json"], "--cra-context requires --profile cra-2026"),
    ],
    ids=["fail-on", "risk-mode", "profile", "class-alone", "class-unknown", "context-alone"],
)
def test_run_rejects_an_option_before_it_writes(
    cli: Cli, tmp_path: Path, evidence_dir: Path, options: list[str], reason: str
) -> None:
    (tmp_path / "context.json").write_text("{}", encoding="utf-8")
    options = [str(tmp_path / o) if o.endswith(".json") else o for o in options]
    output = tmp_path / "out"

    code, _, err = cli(
        "run", *_identity(), "--artifacts-dir", evidence_dir, "--output-dir", output, *options
    )

    assert code == 3
    assert reason in err
    assert not output.exists()


@pytest.mark.integration
@pytest.mark.parametrize(
    ("args", "accepted"),
    [
        (["vex", "a.json", "--policy", "bogus"], ["first-wins", "last-wins", "fail"]),
        # `--format xml` once printed the table and exited 0.
        (["compare", "a.json", "b.json", "--format", "xml"], ["table", "json"]),
    ],
    ids=["vex-policy", "compare-format"],
)
def test_a_rejected_choice_exits_three_and_lists_the_accepted_ones(
    cli: Cli, args: list[str], accepted: list[str]
) -> None:
    code, out, err = cli(*args)

    assert code == 3
    assert out == ""
    assert args[-2] in err
    for value in accepted:
        assert value in err


# ---------------------------------------------------------------------------
# Files and folders
# ---------------------------------------------------------------------------


@pytest.mark.integration
def test_an_output_folder_that_is_a_file_is_reported_without_a_traceback_hint(
    cli: Cli, tmp_path: Path, evidence_dir: Path
) -> None:
    taken = tmp_path / "taken.txt"
    taken.write_text("mine", encoding="utf-8")

    code, _, err = cli("run", *_identity(), "--artifacts-dir", evidence_dir, "--output-dir", taken)

    assert code == 3
    assert "taken.txt is a file, not a folder" in err
    assert "NotADirectoryError" not in err
    assert "Re-run as" not in err
    assert taken.read_text(encoding="utf-8") == "mine"


def _crash(**_: object) -> int:
    raise RuntimeError("boom")


@pytest.mark.integration
def test_a_failure_nobody_expected_keeps_its_class_and_the_hint(
    cli: Cli, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cli_main, "app", _crash)

    code, _, err = cli("schema")

    assert code == 3
    assert "RuntimeError: boom" in err
    assert "Traceback" not in err
    assert "sdlc-evidence --verbose <command>" in err


@pytest.mark.integration
def test_verbose_shows_the_traceback_instead_of_the_hint(
    cli: Cli, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cli_main, "app", _crash)

    code, _, err = cli("--verbose", "schema")

    assert code == 3
    assert "RuntimeError: boom" in err
    assert "Traceback" in err
    assert "Re-run as" not in err


# ---------------------------------------------------------------------------
# --json-logs and --verbose after the command
# ---------------------------------------------------------------------------


@pytest.mark.integration
def test_json_logs_after_the_command_is_answered_in_json(cli: Cli) -> None:
    code, out, err = cli("schema", "--json-logs")

    event = json.loads(out)
    assert (code, err) == (3, "")
    assert event["event"] == "command_failed"
    assert event["error_type"] == "NoSuchOption"
    assert "sdlc-evidence --json-logs <command>" in event["reason"]


@pytest.mark.integration
@pytest.mark.parametrize("option", ["--verbose", "-v"])
def test_verbose_after_the_command_says_where_it_goes(cli: Cli, option: str) -> None:
    code, _, err = cli("schema", option)

    assert code == 3
    assert f"sdlc-evidence {option} <command>" in err


@pytest.mark.integration
def test_an_unknown_option_gets_no_advice_about_its_place(cli: Cli) -> None:
    code, _, err = cli("schema", "--nope")

    assert code == 3
    assert "--nope" in err
    assert "<command>" not in err
