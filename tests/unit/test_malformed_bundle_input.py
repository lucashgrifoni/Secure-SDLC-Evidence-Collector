"""Every command that reads a bundle must read it, and fail on it, the same way.

Eight of them guarded the read with `OSError` and `json.JSONDecodeError` and
nothing else. That covers a missing file and a syntax error; it does not cover
what a corrupted file actually does on the way in. The rest reached the
top-level handler, so the exit code stayed right at 3 while the message became
a bare `ValueError: Exceeds the limit (4300 digits)... use
sys.set_int_max_str_digits()` — which names no file, and points at a remedy
that is not the problem. A pipeline running one of these over many bundles
could not tell which one failed.

`verify` matters most of the group: it is the integrity check, so it is the
command most likely to be run in a loop over artifacts of unknown quality.

The commands had also drifted apart. Under `--json-logs` one unreadable bundle
came back with four wordings of `reason`, and without a `bundle` key in `oscal`
and `compare`. The message for a schema mismatch named the file only in
`verify` and `compare`.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest
from typer.testing import CliRunner

from evidence_collector.application.bundle_file import read_json
from evidence_collector.cli._exit_codes import EXIT_INPUT_ERROR
from evidence_collector.cli.main import app

_SAMPLE = Path(__file__).resolve().parents[2] / "examples" / "sample_release"

# Each entry builds the argv for one command from a bundle path. Commands that
# take the bundle positionally share a shape; `oscal` takes it behind a flag.
BUNDLE_COMMANDS: dict[str, list[str]] = {
    "verify": ["verify", "{bundle}"],
    "vex": ["vex", "{bundle}"],
    "sarif": ["sarif", "{bundle}"],
    "guac": ["guac", "{bundle}"],
    "statement": ["statement", "{bundle}"],
    "enrich": ["enrich", "{bundle}"],
    "oscal": ["oscal", "--kind", "assessment-results", "--bundle", "{bundle}"],
    "compare": ["compare", "{bundle}", "{bundle}"],
    "pack": ["pack", "{bundle}", "--artifact-root", str(_SAMPLE)],
}

MALFORMED: dict[str, bytes] = {
    "nested-past-the-stack-limit": b"[" * 60_000 + b"]" * 60_000,
    "int-past-the-4300-digit-cap": b'{"evidence":[{"n":' + b"9" * 5_000 + b"}]}",
    "undecodable-byte": b'{"evidence":[{"x":"\xff\xfe"}]}',
    "truncated-mid-object": b'{"evidence":[{"x"',
    "html-error-page": b"<html><body>504</body></html>",
}


def _invoke(command: str, bundle: Path) -> tuple[int, str]:
    """Run one command and return its exit code and its output as one line.

    Rich wraps a long path across several lines, so the output is rejoined
    before anything looks for a filename in it — otherwise the assertion would
    depend on how wide the terminal happened to be.
    """
    argv = [part.format(bundle=str(bundle)) for part in BUNDLE_COMMANDS[command]]
    result = CliRunner().invoke(app, argv)
    return result.exit_code, "".join(result.output.split())


@pytest.mark.parametrize("command", sorted(BUNDLE_COMMANDS))
@pytest.mark.parametrize("payload", sorted(MALFORMED))
def test_a_corrupt_bundle_is_reported_against_the_file_it_came_from(
    tmp_path: Path, command: str, payload: str
) -> None:
    bundle = tmp_path / "corrupt.json"
    bundle.write_bytes(MALFORMED[payload])

    code, output = _invoke(command, bundle)

    assert code == EXIT_INPUT_ERROR
    # The command's own handler ran, rather than the failure escaping to the
    # top-level one. That is the whole difference: both exit 3, but only this
    # path says which file and what the tool was trying to do with it. The
    # underlying exception text is still interpolated after the path — it is
    # the detail an operator may need, so it is kept, not suppressed.
    assert "Couldnotread" in output
    assert "corrupt.json" in output


@pytest.mark.parametrize("command", sorted(BUNDLE_COMMANDS))
def test_a_schema_mismatch_is_still_reported_as_a_schema_mismatch(
    tmp_path: Path, command: str
) -> None:
    """The half the widened guard could have broken.

    Pydantic's `ValidationError` is a `ValueError` subclass, so a guard wide
    enough to catch the malformed cases above can swallow it and report a
    schema mismatch as an unreadable file. Clause order decides which wins.
    """
    bundle = tmp_path / "wrong-shape.json"
    bundle.write_text(json.dumps({"bundle_version": "1.0", "evidence": "not a list"}))

    code, output = _invoke(command, bundle)

    assert code == EXIT_INPUT_ERROR
    assert "doesnotmatchthecurrentschema" in output.lower()
    assert "wrong-shape.json" in output


@pytest.mark.parametrize("command", sorted(BUNDLE_COMMANDS))
@pytest.mark.parametrize(
    ("payload", "error_type"),
    [
        pytest.param(b'{"evidence":[{"x"', "JSONDecodeError", id="unreadable"),
        pytest.param(b"[]", "ValidationError", id="schema-mismatch"),
    ],
)
def test_a_load_failure_is_one_event_with_the_same_keys_in_every_command(
    tmp_path: Path, command: str, payload: bytes, error_type: str
) -> None:
    bundle = tmp_path / "corrupt.json"
    bundle.write_bytes(payload)
    argv = [part.format(bundle=str(bundle)) for part in BUNDLE_COMMANDS[command]]

    result = CliRunner().invoke(app, ["--json-logs", *argv])

    assert result.exit_code == EXIT_INPUT_ERROR
    (event,) = [json.loads(line) for line in result.stdout.splitlines()]
    assert set(event) == {"bundle", "error_type", "event", "reason"}
    assert event["event"] == f"{command}_failed"
    assert event["bundle"] == str(bundle)
    assert event["error_type"] == error_type
    assert str(bundle) in event["reason"]


@pytest.mark.parametrize("position", ["before", "after"])
def test_compare_says_that_a_directory_is_not_a_bundle(
    tmp_path: Path, ready_bundle: str, position: str
) -> None:
    """Windows answers "Permission denied" for a directory, which sends the reader astray."""
    good = tmp_path / "good.json"
    good.write_text(ready_bundle, encoding="utf-8")
    folder = tmp_path / "folder"
    folder.mkdir()
    pair = [folder, good] if position == "before" else [good, folder]

    result = CliRunner().invoke(app, ["compare", *map(str, pair)])

    assert result.exit_code == EXIT_INPUT_ERROR
    assert "is a directory, not a file" in result.stderr


@pytest.fixture(scope="module")
def ready_bundle(tmp_path_factory: pytest.TempPathFactory) -> str:
    """The text of the bundle `run` writes for the sample release."""
    output = tmp_path_factory.mktemp("ready")
    # fmt: off
    result = CliRunner().invoke(
        app,
        [
            "run", "--application", "payments-api", "--repository", "acme/payments-api",
            "--release-id", "2026.04.10", "--commit-sha", "abcdef1234567890",
            "--artifacts-dir", str(_SAMPLE / "artifacts"),
            "--attestations-dir", str(_SAMPLE / "attestations"),
            "--artifact-root", str(_SAMPLE), "--output-dir", str(output),
        ],
    )
    # fmt: on
    assert result.exit_code == 0, result.output
    return (output / "bundle.json").read_text(encoding="utf-8")


def _with_a_repeated_key(bundle: str) -> str:
    """Say `not_ready` to a reader that keeps the first value and `ready` to the last."""
    verdict = '"release_status": "ready"'
    assert verdict in bundle
    return bundle.replace(verdict, f'"release_status": "not_ready", {verdict}', 1)


@pytest.mark.parametrize("command", sorted(BUNDLE_COMMANDS))
def test_a_repeated_key_is_still_accepted_and_named_in_a_warning(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    ready_bundle: str,
    command: str,
) -> None:
    monkeypatch.chdir(tmp_path)  # the exports write their default file name
    Path("doubled.json").write_text(_with_a_repeated_key(ready_bundle), encoding="utf-8")

    code, output = _invoke(command, Path("doubled.json"))

    assert code == 0, output
    warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert any("doubled.json" in w and "'release_status'" in w for w in warnings), warnings


def test_a_repeated_key_reaches_json_logs_without_touching_stdout(
    tmp_path: Path, ready_bundle: str
) -> None:
    bundle = tmp_path / "doubled.json"
    bundle.write_text(_with_a_repeated_key(ready_bundle), encoding="utf-8")

    result = CliRunner().invoke(app, ["--json-logs", "verify", str(bundle)])

    assert [json.loads(line)["event"] for line in result.stdout.splitlines()] == ["verify_computed"]
    (log,) = [json.loads(line) for line in result.stderr.splitlines()]
    assert (log["event"], log["level"]) == ("log", "warning")
    assert "'release_status'" in log["message"]


def test_a_warning_about_many_repeated_keys_stays_short_and_escaped(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Key names come from the file: no raw control character may reach a terminal."""
    names = [f"\x1b[31mkey-{index}" + "x" * 500 for index in range(2_000)]
    pairs = ", ".join(f"{json.dumps(name)}: 1" for name in [*names, *names])
    path = tmp_path / "hostile.json"
    path.write_text(f"{{{pairs}}}", encoding="utf-8")

    assert len(read_json(path)) == len(names)

    (message,) = [record.getMessage() for record in caplog.records]
    assert "\x1b" not in message
    assert "and 1995 more" in message
    assert len(message) < 1_000


def test_a_bundle_without_repeated_keys_is_read_in_silence(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, ready_bundle: str
) -> None:
    bundle = tmp_path / "bundle.json"
    bundle.write_text(ready_bundle, encoding="utf-8")

    assert _invoke("verify", bundle)[0] == 0
    assert not caplog.records
