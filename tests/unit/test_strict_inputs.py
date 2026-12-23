"""``--strict-inputs`` stops when an input is not evidence for the release.

By default a file no parser recognises, a file that cannot be read and a
directory that does not exist are reported and the run carries on: the verdict
is about the evidence that was found. A pipeline that wants every input
accounted for had to parse the log. With the flag the command exits 3, the code
for "no verdict", and writes nothing. Without it nothing changes.
"""

from __future__ import annotations

import json
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from evidence_collector.application.integrity import structural_sha256
from evidence_collector.application.orchestrator import run_pipeline
from evidence_collector.cli.main import app
from evidence_collector.domain.models import Application, ReleaseContext

_REAL = Path(__file__).resolve().parents[1] / "fixtures" / "real"
_RELEASE = ["--release-id", "2026.04.10", "--commit-sha", "abcdef1234567890"]
_IDENTITY = ["--application", "payments-api", "--repository", "acme/payments-api"]


@pytest.fixture
def inputs(tmp_path: Path, sample_release_root: Path) -> Path:
    """A folder with the sample release: complete, so its verdict is `ready`."""
    for name in ("artifacts", "attestations"):
        shutil.copytree(sample_release_root / name, tmp_path / name)
    return tmp_path


def _invoke(*args: str) -> Any:
    return CliRunner(env={"COLUMNS": "300"}).invoke(app, list(args))


def _run(inputs: Path, *extra: str, options: tuple[str, ...] = ()) -> Any:
    return _invoke(
        *options,
        "run",
        *_IDENTITY,
        *_RELEASE,
        "--artifacts-dir",
        str(inputs / "artifacts"),
        "--attestations-dir",
        str(inputs / "attestations"),
        "--artifact-root",
        str(inputs),
        "--output-dir",
        str(inputs / "out"),
        *extra,
    )


def _collect(inputs: Path, *extra: str, options: tuple[str, ...] = ()) -> Any:
    return _invoke(
        *options,
        "collect",
        *_RELEASE,
        "--artifacts-dir",
        str(inputs / "artifacts"),
        "--attestations-dir",
        str(inputs / "attestations"),
        "--artifact-root",
        str(inputs),
        "--output",
        str(inputs / "evidence.json"),
        *extra,
    )


def _evaluate(evidence: Path, *extra: str, options: tuple[str, ...] = ()) -> Any:
    return _invoke(
        *options,
        "evaluate",
        "--evidence",
        str(evidence),
        *_IDENTITY,
        *_RELEASE,
        "--output-dir",
        str(evidence.parent / "out"),
        *extra,
    )


def _events(result: Any) -> list[dict[str, Any]]:
    return [json.loads(line) for line in result.output.splitlines() if line.startswith("{")]


def _ignored_file(inputs: Path) -> list[str]:
    (inputs / "artifacts" / "notes.txt").write_text("not evidence\n", encoding="utf-8")
    return []


def _approval_as_pdf(inputs: Path) -> list[str]:
    (inputs / "attestations" / "approval.pdf").write_bytes(b"%PDF-1.7\n")
    return []


def _broken_file(inputs: Path) -> list[str]:
    (inputs / "artifacts" / "broken.json").write_text("{not json", encoding="utf-8")
    return []


def _broken_attestation(inputs: Path) -> list[str]:
    (inputs / "attestations" / "bad.yaml").write_text("evidence_type: nope\n", encoding="utf-8")
    return []


def _missing_directory(inputs: Path) -> list[str]:
    return ["--artifacts-dir", str(inputs / "scanner-otput")]


def _scan_of_another_commit(inputs: Path) -> list[str]:
    source = _REAL / "github-code-scanning" / "trivy.sarif"
    shutil.copy(source, inputs / "artifacts" / "old.sarif")
    return []


def _clean_scan_of_another_commit(inputs: Path) -> list[str]:
    report = json.loads((_REAL / "trivy" / "git-repository.json").read_text(encoding="utf-8"))
    del report["Results"]
    (inputs / "artifacts" / "clean.json").write_text(json.dumps(report), encoding="utf-8")
    return []


_PROBLEMS: dict[str, tuple[Callable[[Path], list[str]], str, str]] = {
    "clean scan of another commit": (
        _clean_scan_of_another_commit,
        "artifacts/clean.json",
        "1 collection error",
    ),
    "ignored": (_ignored_file, "artifacts/notes.txt", "1 file matched no parser"),
    "not an attestation": (
        _approval_as_pdf,
        "attestations/approval.pdf",
        "1 file matched no parser",
    ),
    "broken": (_broken_file, "artifacts/broken.json", "1 collection error"),
    "attestation": (_broken_attestation, "attestations/bad.yaml", "1 collection error"),
    "missing directory": (_missing_directory, "scanner-otput", "1 collection error"),
    "another commit": (
        _scan_of_another_commit,
        "artifacts/old.sarif",
        "1 file made for another commit",
    ),
}


@pytest.mark.parametrize("problem", sorted(_PROBLEMS))
def test_run_stops_and_writes_nothing(problem: str, inputs: Path) -> None:
    arrange, path, count = _PROBLEMS[problem]
    extra = arrange(inputs)

    result = _run(inputs, *extra, "--strict-inputs")

    assert result.exit_code == 3, result.output
    assert path in result.output.replace("\\", "/")
    assert f"--strict-inputs: {count}; no bundle was written" in result.output
    assert not (inputs / "out").exists()


@pytest.mark.parametrize("problem", sorted(_PROBLEMS))
def test_without_the_flag_the_same_inputs_still_give_the_verdict(
    problem: str, inputs: Path
) -> None:
    arrange, path, _ = _PROBLEMS[problem]
    extra = arrange(inputs)

    result = _run(inputs, *extra)

    assert result.exit_code == 0, result.output
    assert path in result.output.replace("\\", "/")
    assert "--strict-inputs" not in result.output
    bundle = json.loads((inputs / "out" / "bundle.json").read_text(encoding="utf-8"))
    assert bundle["summary"]["release_status"] == "ready"


@pytest.mark.parametrize("problem", sorted(_PROBLEMS))
def test_collect_stops_and_writes_nothing(problem: str, inputs: Path) -> None:
    arrange, path, count = _PROBLEMS[problem]
    extra = arrange(inputs)

    result = _collect(inputs, *extra, "--strict-inputs")

    assert result.exit_code == 3, result.output
    assert path in result.output.replace("\\", "/")
    assert f"--strict-inputs: {count}; no evidence file was written" in result.output
    assert not (inputs / "evidence.json").exists()


def test_every_problem_is_counted_in_the_same_line(inputs: Path) -> None:
    _ignored_file(inputs)
    (inputs / "artifacts" / "more.txt").write_text("x\n", encoding="utf-8")
    _broken_file(inputs)
    _broken_attestation(inputs)
    _scan_of_another_commit(inputs)

    result = _run(inputs, "--strict-inputs")

    assert result.exit_code == 3
    assert (
        "--strict-inputs: 2 collection errors, 2 files matched no parser, "
        "1 file made for another commit; no bundle was written" in result.output
    )


def test_a_complete_input_set_gives_the_same_bundle_with_and_without_the_flag(
    inputs: Path,
) -> None:
    assert _run(inputs).exit_code == 0
    plain = structural_sha256(inputs / "out" / "bundle.json")

    result = _run(inputs, "--strict-inputs")

    assert result.exit_code == 0, result.output
    assert structural_sha256(inputs / "out" / "bundle.json") == plain


def test_the_sample_folders_are_accepted_as_they_are_published(
    tmp_path: Path, sample_release_root: Path
) -> None:
    # The waiver folder of the sample has a README, like the attestation templates.
    assert (sample_release_root / "exceptions" / "README.md").is_file()
    folders = ("artifacts", "attestations", "exceptions")
    directories = [
        arg for name in folders for arg in (f"--{name}-dir", str(sample_release_root / name))
    ]
    result = _invoke(
        "run",
        *_IDENTITY,
        *_RELEASE,
        *directories,
        "--artifact-root",
        str(sample_release_root),
        "--output-dir",
        str(tmp_path / "out"),
        "--strict-inputs",
    )

    assert result.exit_code == 0, result.output
    assert "matched no parser" not in result.output


def test_the_bundle_of_an_earlier_run_is_left_as_it_was(inputs: Path) -> None:
    assert _run(inputs).exit_code == 0
    before = {p.name: p.read_bytes() for p in (inputs / "out").iterdir()}
    _ignored_file(inputs)

    assert _run(inputs, "--strict-inputs").exit_code == 3

    assert {p.name: p.read_bytes() for p in (inputs / "out").iterdir()} == before


def test_an_unreadable_waiver_stops_run_and_evaluate(inputs: Path) -> None:
    waivers = inputs / "exceptions"
    waivers.mkdir()
    (waivers / "w.yaml").write_text("exception_id: EXC-1\n", encoding="utf-8")
    assert _collect(inputs).exit_code == 0
    waiver = ["--exceptions-dir", str(waivers), "--strict-inputs"]

    assert _run(inputs, *waiver).exit_code == 3
    result = _evaluate(inputs / "evidence.json", *waiver)

    assert result.exit_code == 3, result.output
    assert "--strict-inputs: 1 collection error; no bundle was written" in result.output
    assert not (inputs / "out").exists()


def test_evaluate_stops_on_what_collect_could_not_read(inputs: Path) -> None:
    """`collect` records the failure; the flag on `evaluate` acts on it."""
    _broken_file(inputs)
    assert _collect(inputs).exit_code == 0

    result = _evaluate(inputs / "evidence.json", "--strict-inputs")

    assert result.exit_code == 3, result.output
    assert "artifacts/broken.json" in result.output
    assert not (inputs / "out").exists()
    assert _evaluate(inputs / "evidence.json").exit_code == 0


def test_evaluate_stops_on_what_collect_ignored(inputs: Path) -> None:
    """`collect` writes the list into the evidence file, so one flag is enough."""
    _ignored_file(inputs)
    assert _collect(inputs).exit_code == 0

    result = _evaluate(inputs / "evidence.json", "--strict-inputs")

    assert result.exit_code == 3, result.output
    assert "notes.txt" in result.output
    assert "--strict-inputs: 1 file matched no parser; no bundle was written" in result.output
    assert not (inputs / "out").exists()


def test_evaluate_lists_what_collect_ignored(inputs: Path) -> None:
    _ignored_file(inputs)
    assert _collect(inputs).exit_code == 0

    result = _evaluate(inputs / "evidence.json", options=("--json-logs",))

    assert result.exit_code == 0, result.output
    ignored = [e for e in _events(result) if e["event"] == "artifact_ignored"]
    assert [Path(e["path"]).as_posix() for e in ignored] == ["artifacts/notes.txt"]


@pytest.mark.parametrize("version", ["4.3", "3.x"])
def test_an_evidence_file_of_an_earlier_version_is_accepted(version: str, inputs: Path) -> None:
    assert _collect(inputs).exit_code == 0
    file = inputs / "evidence.json"
    data = json.loads(file.read_text(encoding="utf-8"))
    del data["ignored_files"]
    file.write_text(json.dumps(data if version == "4.3" else data["evidence"]), encoding="utf-8")

    result = _evaluate(file, "--strict-inputs")

    assert result.exit_code == 0, result.output


@pytest.mark.parametrize("value", ["artifacts/notes.txt", None, 7, [7], {"a": "b"}])
def test_a_malformed_list_of_ignored_files_is_an_input_error(value: Any, inputs: Path) -> None:
    assert _collect(inputs).exit_code == 0
    file = inputs / "evidence.json"
    data = json.loads(file.read_text(encoding="utf-8"))
    file.write_text(json.dumps({**data, "ignored_files": value}), encoding="utf-8")

    result = _evaluate(file)

    assert result.exit_code == 3, result.output
    assert "`ignored_files` must be a list of paths" in result.output
    assert not (inputs / "out").exists()


def test_evaluate_stops_on_a_scan_of_another_commit(inputs: Path) -> None:
    _scan_of_another_commit(inputs)
    assert _collect(inputs).exit_code == 0

    result = _evaluate(inputs / "evidence.json", "--strict-inputs")

    assert result.exit_code == 3, result.output
    assert "artifacts/old.sarif" in result.output
    assert "1 file made for another commit" in result.output


def test_evaluate_stops_on_evidence_collected_for_another_release(inputs: Path) -> None:
    assert _collect(inputs).exit_code == 0
    args = [
        "evaluate",
        "--evidence",
        str(inputs / "evidence.json"),
        *_IDENTITY,
        "--release-id",
        "2026.05.01",
        "--commit-sha",
        "abcdef1234567890",
        "--output-dir",
        str(inputs / "out"),
    ]

    result = _invoke(*args, "--strict-inputs")

    assert result.exit_code == 3, result.output
    assert not (inputs / "out").exists()
    assert _invoke(*args).exit_code == 0  # conditional, below the default threshold


def test_evaluate_with_nothing_to_report_keeps_its_verdict(inputs: Path) -> None:
    assert _collect(inputs).exit_code == 0

    result = _evaluate(inputs / "evidence.json", "--strict-inputs")

    assert result.exit_code == 0, result.output
    assert (inputs / "out" / "bundle.json").is_file()


@pytest.mark.parametrize(
    ("command", "event"), [("run", "run_failed"), ("collect", "collect_failed")]
)
def test_the_ndjson_stream_names_each_input_and_ends_with_the_failure(
    command: str, event: str, inputs: Path
) -> None:
    _ignored_file(inputs)
    _broken_file(inputs)
    _scan_of_another_commit(inputs)
    call = {"run": _run, "collect": _collect}[command]

    result = call(inputs, "--strict-inputs", options=("--json-logs",))

    assert result.exit_code == 3
    events = _events(result)
    names = [e["event"] for e in events]
    assert names == [
        "collection_error",
        "artifact_ignored",
        "evidence_commit_mismatch",
        event,
    ]
    assert events[-1]["reason"].startswith("--strict-inputs: 1 collection error, 1 file ")


def test_evaluate_reports_the_failure_under_its_own_event(inputs: Path) -> None:
    _broken_file(inputs)
    assert _collect(inputs).exit_code == 0

    result = _evaluate(inputs / "evidence.json", "--strict-inputs", options=("--json-logs",))

    assert [e["event"] for e in _events(result)] == ["collection_error", "evaluate_failed"]


# --- collect with nothing to collect -----------------------------------------


def test_collect_without_a_source_says_so_and_still_writes_the_file(tmp_path: Path) -> None:
    output = tmp_path / "evidence.json"

    result = _invoke("collect", *_RELEASE, "--output", str(output))

    assert result.exit_code == 0, result.output
    assert "no evidence source was given (--artifacts-dir or --attestations-dir)" in result.output
    assert json.loads(output.read_text(encoding="utf-8")) == {
        "evidence": [],
        "collection_errors": [],
        "ignored_files": [],
    }


def test_collect_without_a_source_emits_an_event(tmp_path: Path) -> None:
    result = _invoke(
        "--json-logs", "collect", *_RELEASE, "--output", str(tmp_path / "evidence.json")
    )

    events = {e["event"]: e for e in _events(result)}
    assert set(events) == {"no_evidence_source", "evidence_collected"}
    assert events["evidence_collected"]["evidence_count"] == 0


def test_collect_without_a_source_exits_3_with_the_flag(tmp_path: Path) -> None:
    output = tmp_path / "evidence.json"

    result = _invoke("collect", *_RELEASE, "--output", str(output), "--strict-inputs")

    assert result.exit_code == 3, result.output
    assert "no evidence source was given" in result.output
    assert not output.exists()


# --- the library -------------------------------------------------------------


def test_the_pipeline_raises_before_it_writes(inputs: Path) -> None:
    from evidence_collector.application.strict_inputs import UnusedInputsError

    _ignored_file(inputs)
    _broken_file(inputs)

    with pytest.raises(UnusedInputsError) as caught:
        run_pipeline(
            Application(name="payments-api", repository="acme/payments-api"),
            ReleaseContext(release_id="2026.04.10", commit_sha="abcdef1234567890"),
            artifacts_dirs=[inputs / "artifacts"],
            output_dir=inputs / "out",
            artifact_root=inputs,
            strict_inputs=True,
        )

    unused = caught.value.inputs
    assert [p.as_posix() for p in unused.ignored] == ["artifacts/notes.txt"]
    assert [e.path for e in unused.errors] == ["artifacts/broken.json"]
    assert unused.other_commit == []
    assert str(caught.value) == "1 collection error, 1 file matched no parser"
    assert not (inputs / "out").exists()
