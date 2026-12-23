"""A waiver that covers more than its reader expects, or nothing at all, is reported.

A waiver without a scope applies to every application and release, and nothing
limits how long one lasts. A waiver whose `control_id` is not in the catalog
waives nothing. All of them are accepted, as before, and none of these warnings
changes a verdict or an exit code.
"""

from __future__ import annotations

import json
import shutil
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from evidence_collector.cli.main import app
from evidence_collector.domain.models import EvidenceException
from evidence_collector.parsers import parse_exception
from tests.conftest import Cli

_APPLICATION = "payments-api"
_RELEASE = "2026.04.10"
_EVERYWHERE = "covers every application and release"
_NOW = datetime.now(tz=UTC).replace(microsecond=0)


@pytest.fixture
def runner() -> CliRunner:
    return CliRunner(env={"COLUMNS": "400"})


def _waiver(path: Path, days: int = 30, **fields: Any) -> Path:
    """A waiver in force now for `days` days, scoped to the release unless told otherwise."""
    waiver = {
        "exception_id": "EXC-1",
        "control_id": "ORG-CODE-REVIEW",
        "approver": "appsec-lead@example.com",
        "approved_at": (_NOW - timedelta(days=1)).isoformat(),
        "expires_at": (_NOW + timedelta(days=days - 1)).isoformat(),
        "justification": "The review happened outside the repository.",
        "scope": {"application": _APPLICATION, "release_id": _RELEASE},
        **fields,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(waiver), encoding="utf-8")
    return path


def _release(
    runner: CliRunner, tmp_path: Path, *options: str, inputs: Sequence[str] = ()
) -> tuple[str, Path]:
    """Run the pipeline over the waivers in `tmp_path/waivers`, and `inputs` if given."""
    output = tmp_path / "out"
    result = runner.invoke(
        app,
        [
            *options,
            "run",
            "--application",
            _APPLICATION,
            "--repository",
            "acme/payments-api",
            "--release-id",
            _RELEASE,
            "--commit-sha",
            "abcdef1234567890",
            "--exceptions-dir",
            str(tmp_path / "waivers"),
            "--output-dir",
            str(output),
            *inputs,
        ],
    )
    # Most controls have no evidence, so the verdict is the same with any waiver.
    assert result.exit_code == 2, result.output
    return result.stdout, output


def _events(stdout: str, name: str) -> list[dict[str, Any]]:
    records = [json.loads(line) for line in stdout.splitlines()]
    return [record for record in records if record["event"] == name]


def _status(output: Path, control_id: str) -> str:
    bundle = json.loads((output / "bundle.json").read_text(encoding="utf-8"))
    (status,) = [
        e["evaluation_status"]
        for e in bundle["control_evaluations"]
        if e["control_id"] == control_id
    ]
    return str(status)


# ---------------------------------------------------------------------------
# A waiver that covers more than this release
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("days", "scope", "warnings"),
    [
        pytest.param(30, None, [_EVERYWHERE], id="no scope"),
        pytest.param(30, {}, [_EVERYWHERE], id="empty scope"),
        pytest.param(30, {"application": "", "release_id": None}, [_EVERYWHERE], id="blank scope"),
        pytest.param(400, {"application": _APPLICATION}, ["lasts 400 days"], id="long"),
        pytest.param(2922, None, [_EVERYWHERE, "lasts 2922 days"], id="no scope and long"),
        pytest.param(93, {"release_id": _RELEASE}, ["lasts 93 days"], id="just over the limit"),
        # Three calendar months can have 92 days.
        pytest.param(92, {"application": _APPLICATION}, [], id="three months"),
        pytest.param(30, {"release_id": _RELEASE}, [], id="release only"),
    ],
)
def test_run_reports_a_waiver_that_covers_more_than_the_release(
    runner: CliRunner, tmp_path: Path, days: int, scope: Any, warnings: list[str]
) -> None:
    _waiver(tmp_path / "waivers" / "w.json", days, scope=scope)

    stdout, output = _release(runner, tmp_path)
    events = _events(_release(runner, tmp_path, "--json-logs")[0], "waiver_warning")

    assert _status(output, "ORG-CODE-REVIEW") == "waived"
    line = f"  - EXC-1 (ORG-CODE-REVIEW): {', '.join(warnings)}"
    assert (line in stdout) is bool(warnings)
    assert ("Waivers to check:" in stdout) is bool(warnings)
    assert events == (
        [
            {
                "event": "waiver_warning",
                "exception_id": "EXC-1",
                "control_id": "ORG-CODE-REVIEW",
                "warnings": warnings,
            }
        ]
        if warnings
        else []
    )


def test_a_window_longer_than_the_limit_by_a_second_is_long(
    runner: CliRunner, tmp_path: Path
) -> None:
    expires = _NOW + timedelta(days=91, seconds=1)
    _waiver(tmp_path / "waivers" / "w.json", 92, expires_at=expires.isoformat())

    assert "EXC-1 (ORG-CODE-REVIEW): lasts 93 days" in _release(runner, tmp_path)[0]


def test_the_reports_say_what_an_applied_waiver_covers(runner: CliRunner, tmp_path: Path) -> None:
    _waiver(tmp_path / "waivers" / "wide.json", 2922, scope=None)
    _waiver(
        tmp_path / "waivers" / "narrow.json", exception_id="EXC-2", control_id="ORG-REL-ROLLBACK"
    )

    _, output = _release(runner, tmp_path)

    markdown = (output / "report.md").read_text(encoding="utf-8")
    assert (
        f"- **`EXC-1`** (ORG-CODE-REVIEW, {_EVERYWHERE}, lasts 2922 days): The review" in markdown
    )
    assert "- **`EXC-2`** (ORG-REL-ROLLBACK): The review" in markdown
    html = (output / "summary.html").read_text(encoding="utf-8")
    assert (
        f"approved by appsec-lead@example.com · {_EVERYWHERE} · lasts 2922 days · expires" in html
    )
    assert html.count(_EVERYWHERE) == 1


def test_a_waiver_that_waived_nothing_is_not_reported_for_its_scope(
    runner: CliRunner, tmp_path: Path
) -> None:
    """The warning is about this verdict. `exceptions list` is for the whole directory."""
    review = {
        "evidence_type": "code_review",
        "producer": "github",
        "subject_ref": _APPLICATION,
        "summary": "Reviewed.",
    }
    attestations = tmp_path / "attestations"
    attestations.mkdir()
    (attestations / "review.json").write_text(json.dumps(review), encoding="utf-8")
    _waiver(tmp_path / "waivers" / "w.json", 2922, scope=None)
    evidence = tmp_path / "evidence.json"
    release = ["--release-id", _RELEASE, "--commit-sha", "abcdef1234567890"]
    collected = runner.invoke(
        app,
        ["collect", *release, "--attestations-dir", str(attestations), "--output", str(evidence)],
    )
    assert collected.exit_code == 0, collected.output

    result = runner.invoke(
        app,
        [
            "evaluate",
            "--evidence",
            str(evidence),
            "--application",
            _APPLICATION,
            "--repository",
            "acme/payments-api",
            *release,
            "--exceptions-dir",
            str(tmp_path / "waivers"),
            "--output-dir",
            str(tmp_path / "out"),
        ],
    )

    assert _status(tmp_path / "out", "ORG-CODE-REVIEW") == "partial", result.output
    assert "Waivers to check" not in result.stdout


# ---------------------------------------------------------------------------
# A waiver that names no control of the catalog
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("control_id", "hint"),
    [
        ("SSDF-PW-7", ", did you mean SSDF-PW.7?"),
        ("ssdf-pw.7", ", did you mean SSDF-PW.7?"),
        ("SSDF PW 7", ", did you mean SSDF-PW.7?"),
        # One digit away is another control, so it is not suggested.
        ("SSDF-PW.77", ""),
        ("AI-PROMPT-INJ", ""),
    ],
)
def test_run_reports_a_waiver_for_a_control_the_catalog_does_not_have(
    runner: CliRunner, tmp_path: Path, control_id: str, hint: str
) -> None:
    _waiver(tmp_path / "waivers" / "w.json", control_id=control_id)

    stdout, output = _release(runner, tmp_path)
    (event,) = _events(_release(runner, tmp_path, "--json-logs")[0], "waiver_warning")

    reason = f"the catalog has no control {control_id}{hint}"
    assert f"  - EXC-1 ({control_id}): {reason}" in stdout
    assert event["warnings"] == [reason]
    assert _status(output, "SSDF-PW.7") == "missing"
    markdown = (output / "report.md").read_text(encoding="utf-8")
    assert f"| not applied: {reason} |" in markdown
    html = (output / "summary.html").read_text(encoding="utf-8")
    assert f"not applied: {reason}" in html


def test_two_controls_with_the_same_letters_and_digits_are_told_apart(
    runner: CliRunner, tmp_path: Path
) -> None:
    catalog = {
        "controls": [
            {
                "control_id": control_id,
                "framework": "ORG_INTERNAL",
                "name": f"Control {control_id}",
                "description": "A control of our own.",
                "criticality": "critical",
                "required_evidence_types": [evidence_type],
            }
            for control_id, evidence_type in (("ACME-1.1", "sbom"), ("ACME-11", "sast_scan"))
        ]
    }
    (tmp_path / "catalog.yaml").write_text(json.dumps(catalog), encoding="utf-8")
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    shutil.copy("examples/sample_release/artifacts/sbom.cdx.json", artifacts)
    # The SBOM is there, so the first waiver is not needed. Its control exists.
    _waiver(tmp_path / "waivers" / "a.json", control_id="ACME-1.1")
    _waiver(tmp_path / "waivers" / "b.json", exception_id="EXC-2", control_id="acme-1-1")

    stdout, output = _release(
        runner,
        tmp_path,
        inputs=["--catalog", str(tmp_path / "catalog.yaml"), "--artifacts-dir", str(artifacts)],
    )

    assert _status(output, "ACME-1.1") == "met"
    assert "EXC-1" not in stdout
    reason = "the catalog has no control acme-1-1, did you mean ACME-1.1 or ACME-11?"
    assert f"  - EXC-2 (acme-1-1): {reason}" in stdout


@pytest.mark.parametrize(
    ("fields", "reason"),
    [
        pytest.param(
            {"scope": {"application": "other-api"}},
            "out of scope for this application/release",
            id="another application",
        ),
        pytest.param(
            {
                "approved_at": "2025-01-01T00:00:00+00:00",
                "expires_at": "2025-02-01T00:00:00+00:00",
            },
            "expired 2025-02-01T00:00:00+00:00",
            id="expired",
        ),
    ],
)
def test_a_waiver_that_is_not_for_this_release_is_not_reported(
    runner: CliRunner, tmp_path: Path, fields: dict[str, Any], reason: str
) -> None:
    """A shared directory holds waivers for other applications, which may use another catalog."""
    _waiver(tmp_path / "waivers" / "w.json", **{"control_id": "SSDF-PW-7", **fields})

    stdout, output = _release(runner, tmp_path)

    assert "Waivers to check" not in stdout
    assert f"| {reason} |" in (output / "report.md").read_text(encoding="utf-8")


def test_a_long_list_of_waivers_is_cut_on_the_console_only(
    runner: CliRunner, tmp_path: Path
) -> None:
    for number in range(13):
        waiver = tmp_path / "waivers" / f"{number:02}.json"
        _waiver(waiver, exception_id=f"EXC-{number:02}", control_id=f"NO-{number}")

    stdout, _ = _release(runner, tmp_path)

    assert "  - EXC-09 (NO-9): the catalog has no control NO-9" in stdout
    assert "EXC-10" not in stdout
    assert "  ... and 3 more" in stdout
    events = _events(_release(runner, tmp_path, "--json-logs")[0], "waiver_warning")
    assert len(events) == 13


def test_evaluate_gives_the_same_warnings(runner: CliRunner, tmp_path: Path) -> None:
    _waiver(tmp_path / "waivers" / "a.json", 2922, scope=None)
    _waiver(tmp_path / "waivers" / "b.json", exception_id="EXC-2", control_id="SSDF-PW-7")
    evidence = tmp_path / "evidence.json"
    evidence.write_text('{"evidence": []}', encoding="utf-8")
    command = [
        "evaluate",
        "--evidence",
        str(evidence),
        "--application",
        _APPLICATION,
        "--repository",
        "acme/payments-api",
        "--release-id",
        _RELEASE,
        "--commit-sha",
        "abcdef1234567890",
        "--exceptions-dir",
        str(tmp_path / "waivers"),
        "--output-dir",
        str(tmp_path / "evaluated"),
    ]

    result = runner.invoke(app, command)

    assert result.exit_code == 2, result.output
    from_run, _ = _release(runner, tmp_path)
    block = from_run[from_run.index("Waivers to check:") :].splitlines()[:3]
    assert "\n".join(block) in result.stdout
    assert len(block) == 3


def test_the_text_of_a_waiver_reaches_the_console_as_written(
    runner: CliRunner, tmp_path: Path
) -> None:
    """Rich reads `[/x]` as a closing tag and `[bold]` as an opening one."""
    _waiver(tmp_path / "waivers" / "w.json", exception_id="EXC[/x]", control_id="[bold]PW")

    assert (
        "  - EXC[/x] ([bold]PW): the catalog has no control [bold]PW"
        in (_release(runner, tmp_path)[0])
    )


# ---------------------------------------------------------------------------
# exceptions validate and exceptions list
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("days", "scope", "warnings"),
    [
        (2922, None, [_EVERYWHERE, "lasts 2922 days"]),
        (30, None, [_EVERYWHERE]),
        (92, {"application": _APPLICATION}, []),
    ],
)
def test_the_exceptions_commands_report_what_a_waiver_covers(
    runner: CliRunner, tmp_path: Path, days: int, scope: Any, warnings: list[str]
) -> None:
    path = _waiver(tmp_path / "w.json", days, scope=scope)

    validated = runner.invoke(app, ["exceptions", "validate", str(path)])
    listed = runner.invoke(app, ["exceptions", "list", str(tmp_path)])
    as_events = [
        runner.invoke(app, ["--json-logs", "exceptions", *command])
        for command in (["validate", str(path)], ["list", str(tmp_path)])
    ]

    assert [r.exit_code for r in (validated, listed, *as_events)] == [0, 0, 0, 0]
    note = f" ({', '.join(warnings)})" if warnings else ""
    expires = json.loads(path.read_text(encoding="utf-8"))["expires_at"]
    assert validated.stdout.rstrip().endswith(f"expires_at={expires}{note}")
    assert ("lasts 2922 days" in listed.stdout) is ("lasts 2922 days" in warnings)
    assert ("global" in listed.stdout) is (_EVERYWHERE in warnings)
    (one,) = _events(as_events[0].stdout, "exception_validated")
    (other,) = _events(as_events[1].stdout, "exception_listed")
    assert one["warnings"] == other["warnings"] == warnings


def test_validate_can_require_that_the_catalog_has_the_control(
    runner: CliRunner, tmp_path: Path
) -> None:
    """Only on request: waivers in one folder can be for several catalogs."""
    known = _waiver(tmp_path / "known.json", exception_id="EXC-KNOWN")
    typo = _waiver(tmp_path / "typo.json", exception_id="EXC-TYPO", control_id="SSDF-PW-7")
    other = _waiver(tmp_path / "other.json", exception_id="EXC-OTHER", control_id="AI-RED-TEAM")
    command = ["exceptions", "validate", str(typo), str(other), str(known)]

    as_before = runner.invoke(app, command)
    checked = runner.invoke(app, [*command, "--catalog", "catalog"])
    events = runner.invoke(app, ["--json-logs", *command, "--catalog", "catalog"]).stdout

    assert as_before.exit_code == 0
    assert as_before.stdout.count(" valid ") == 3
    assert checked.exit_code == 3
    assert "EXC-KNOWN valid" in checked.stdout
    assert checked.stdout.count(" valid ") == 1
    reason = "the catalog has no control SSDF-PW-7, did you mean SSDF-PW.7?"
    assert f"Invalid exception file {typo}: {reason}" in checked.stderr
    refused = _events(events, "exception_invalid")
    assert [e["path"] for e in refused] == [str(typo), str(other)]
    assert reason in refused[0]["reason"]
    assert [e["path"] for e in _events(events, "exception_validated")] == [str(known)]


def test_validate_accepts_a_catalog_file(runner: CliRunner, tmp_path: Path) -> None:
    catalog = tmp_path / "own.yaml"
    catalog.write_text(
        "controls:\n- {control_id: ORG-1, framework: ORG_INTERNAL, name: One, description: One, "
        "criticality: low, required_evidence_types: [sbom]}\n",
        encoding="utf-8",
    )
    mine = _waiver(tmp_path / "mine.json", control_id="ORG-1")
    default = _waiver(tmp_path / "default.json")

    results = [
        runner.invoke(app, ["exceptions", "validate", "--catalog", str(catalog), str(path)])
        for path in (mine, default)
    ]

    assert [result.exit_code for result in results] == [0, 3]


def test_validate_stops_when_the_catalog_is_not_there(cli: Cli, tmp_path: Path) -> None:
    waiver = _waiver(tmp_path / "w.json")

    code, out, err = cli("exceptions", "validate", str(waiver), "--catalog", "nope.yaml")

    assert code == 3
    assert "nope.yaml" in err
    assert " valid " not in out


def _unreadable(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    def locked(path: str | Path) -> EvidenceException:
        if Path(path).name == name:
            raise PermissionError(13, "Permission denied", str(path))
        return parse_exception(path)

    monkeypatch.setattr("evidence_collector.cli.commands.exceptions.parse_exception", locked)


def test_validate_goes_on_after_a_file_it_cannot_open(
    runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    locked = _waiver(tmp_path / "a.json", exception_id="EXC-LOCKED")
    readable = _waiver(tmp_path / "b.json")
    _unreadable(monkeypatch, "a.json")

    result = runner.invoke(app, ["exceptions", "validate", str(locked), str(readable)])
    events = runner.invoke(
        app, ["--json-logs", "exceptions", "validate", str(locked), str(readable)]
    ).stdout

    assert result.exit_code == 3
    assert "Invalid exception file" in result.stderr
    assert "Permission denied" in result.stderr
    assert "EXC-1 valid" in result.stdout
    assert [e["path"] for e in _events(events, "exception_invalid")] == [str(locked)]
    assert [e["path"] for e in _events(events, "exception_validated")] == [str(readable)]


def test_list_goes_on_after_a_file_it_cannot_open(
    runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _waiver(tmp_path / "a.json", exception_id="EXC-LOCKED")
    _waiver(tmp_path / "b.json")
    _unreadable(monkeypatch, "a.json")

    result = runner.invoke(app, ["exceptions", "list", str(tmp_path)])

    assert result.exit_code == 3
    assert "Skipped exception file" in result.stderr
    assert "EXC-1" in result.stdout
    assert "1 active · 0 not in force · 1 unparseable" in result.stdout
