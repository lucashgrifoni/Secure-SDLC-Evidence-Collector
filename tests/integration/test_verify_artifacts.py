"""`evaluate --verify-artifacts` compares the artifacts with the hashes in the evidence."""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from evidence_collector.application.integrity import structural_sha256
from tests.conftest import Cli

_ANCHOR = ["--release-id", "2026.04.10", "--commit-sha", "abc123def4567890"]
_IDENTITY = ["--application", "payments-api", "--repository", "acme/payments-api", *_ANCHOR]


@pytest.fixture
def release(cli: Cli, tmp_path: Path, sample_release_root: Path) -> Path:
    """A copy of the sample release, with the evidence that `collect` wrote from it."""
    root = tmp_path / "release"
    shutil.copytree(sample_release_root, root)
    folders = [f"--{name}-dir={root / name}" for name in ("artifacts", "attestations")]
    code, _, err = cli(
        "collect", *_ANCHOR, *folders, "--artifact-root", root, "--output", root / "evidence.json"
    )
    assert code == 0, err
    return root


def _evaluate(
    cli: Cli, release: Path, *options: str, json_logs: bool = False
) -> tuple[int, dict[str, Any], str]:
    code, out, err = cli(
        *(["--json-logs"] if json_logs else []),
        "evaluate",
        *_IDENTITY,
        *("--evidence", release / "evidence.json", "--output-dir", release / "out"),
        *options,
    )
    assert code != 3, err
    bundle = json.loads((release / "out" / "bundle.json").read_text(encoding="utf-8"))
    return code, bundle, out


def _records(release: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = json.loads(
        (release / "evidence.json").read_text(encoding="utf-8")
    )["evidence"]
    return records


def _errors(bundle: dict[str, Any]) -> list[dict[str, str]]:
    """The collection errors; the bundle has no such key when there are none."""
    errors: list[dict[str, str]] = bundle.get("collection_errors", [])
    return errors


def _edit(release: Path, **changes: str | None) -> dict[str, Any]:
    """Change fields of the first record's file reference, and return that record."""
    records = _records(release)
    records[0]["raw"].update(changes)
    (release / "evidence.json").write_text(json.dumps({"evidence": records}), encoding="utf-8")
    return records[0]


def _verify(release: Path) -> list[str]:
    return ["--verify-artifacts", "--artifact-root", str(release)]


def test_artifacts_that_did_not_change_leave_the_bundle_as_it_is(cli: Cli, release: Path) -> None:
    _evaluate(cli, release)
    plain = structural_sha256(release / "out" / "bundle.json")

    code, bundle, out = _evaluate(cli, release, *_verify(release))

    assert code == 0
    assert bundle["summary"]["release_status"] == "ready"
    assert structural_sha256(release / "out" / "bundle.json") == plain
    count = len(bundle["evidence"])
    assert f"compared with their artifact: {count} of {count}. Files that do not match: 0." in out


@pytest.mark.parametrize("change", ["edited", "deleted", "a folder"])
def test_an_artifact_that_is_not_the_one_collected_lowers_the_verdict(
    cli: Cli, release: Path, change: str
) -> None:
    before = _records(release)
    name = before[0]["raw"]["artifact_path"]
    artifact = release / name
    artifact.unlink()
    if change == "edited":
        artifact.write_text("{}", encoding="utf-8")
    elif change == "a folder":
        artifact.mkdir()

    code, bundle, _ = _evaluate(cli, release, *_verify(release))

    assert bundle["summary"]["release_status"] == "conditional"
    assert [error["path"] for error in _errors(bundle)] == [name]
    assert str(release) not in json.dumps(bundle), "the reason must not publish a local path"
    assert code == 0, "the default gate stops at not_ready, as for evidence of another commit"
    assert _evaluate(cli, release, *_verify(release), "--fail-on=conditional")[0] == 1


def test_two_files_with_one_path_lower_the_verdict(cli: Cli, release: Path) -> None:
    """The evidence of two jobs can have one path for two files, and only one is there."""
    records = _records(release)
    raw = {**records[0]["raw"], "integrity_hash": f"sha256:{'0' * 64}"}
    records.append({**records[0], "evidence_id": "EVD-OF-ANOTHER-JOB", "raw": raw})
    (release / "evidence.json").write_text(json.dumps({"evidence": records}), encoding="utf-8")

    _, bundle, _ = _evaluate(cli, release, *_verify(release))

    assert bundle["summary"]["release_status"] == "conditional"
    [error] = _errors(bundle)
    assert error["path"] == raw["artifact_path"]
    assert error["reason"].startswith("the evidence has two different files with this path")
    # The error explains the verdict, so the bundle does not contradict itself.
    assert cli("verify", release / "out" / "bundle.json", "--consistency")[0] == 0


def test_a_failed_record_stays_when_its_artifact_is_gone(cli: Cli, release: Path) -> None:
    """Deleting the report of a failed scan must not remove the failure."""
    records = _records(release)
    failed = next(record for record in records if record["evidence_type"] == "sast_scan")
    failed["status"] = "failed"
    (release / "evidence.json").write_text(json.dumps({"evidence": records}), encoding="utf-8")
    _, plain, _ = _evaluate(cli, release)
    (release / failed["raw"]["artifact_path"]).unlink()

    _, bundle, _ = _evaluate(cli, release, *_verify(release))

    assert plain["summary"]["release_status"] != "ready"
    assert bundle["summary"]["release_status"] == plain["summary"]["release_status"]
    statuses = [item["evaluation_status"] for item in plain["control_evaluations"]]
    assert [item["evaluation_status"] for item in bundle["control_evaluations"]] == statuses
    assert [record["evidence_id"] for record in bundle["evidence"]] == [
        record["evidence_id"] for record in records
    ]


def test_without_the_option_no_artifact_is_needed(cli: Cli, release: Path) -> None:
    shutil.rmtree(release / "artifacts")

    code, bundle, _ = _evaluate(cli, release)

    assert code == 0
    assert bundle["summary"]["release_status"] == "ready"
    assert _errors(bundle) == []


@pytest.mark.parametrize("absolute", [True, False])
def test_a_path_outside_the_root_is_reported_and_not_accepted(
    cli: Cli, release: Path, tmp_path: Path, absolute: bool
) -> None:
    """The evidence can come from another job, so it does not choose what is read."""
    outside = tmp_path / "outside.json"
    outside.write_text("{}", encoding="utf-8")
    digest = hashlib.sha256(outside.read_bytes()).hexdigest()
    path = str(outside) if absolute else "../outside.json"
    _edit(release, artifact_path=path, integrity_hash=f"sha256:{digest}")

    _, bundle, _ = _evaluate(cli, release, *_verify(release))

    assert bundle["summary"]["release_status"] == "conditional"
    (error,) = _errors(bundle)
    assert error["path"] == path
    assert "outside" in error["reason"].removeprefix(path)


@pytest.mark.parametrize(
    "changes",
    [
        {"artifact_path": None, "artifact_uri": "https://example.test/runs/1"},
        {"integrity_hash": None},
        {"integrity_hash": "sha512:" + "0" * 128},
    ],
)
def test_a_record_with_nothing_to_compare_is_named(
    cli: Cli, release: Path, changes: dict[str, str | None]
) -> None:
    record = _edit(release, **changes)

    code, bundle, out = _evaluate(cli, release, *_verify(release))
    _, _, events = _evaluate(cli, release, *_verify(release), json_logs=True)

    assert code == 0
    assert bundle["summary"]["release_status"] == "ready"
    assert record["evidence_id"] in out
    (event,) = [
        e for e in map(json.loads, events.splitlines()) if e["event"] == "artifacts_checked"
    ]
    assert event == {
        "event": "artifacts_checked",
        "evidence_count": len(bundle["evidence"]),
        "mismatch_count": 0,
        "not_checked": [record["evidence_id"]],
    }


def test_the_hash_can_be_in_capital_letters(cli: Cli, release: Path) -> None:
    digest = _records(release)[0]["raw"]["integrity_hash"].removeprefix("sha256:")
    _edit(release, integrity_hash=f"sha256:{digest.upper()}")

    _, bundle, _ = _evaluate(cli, release, *_verify(release))

    assert _errors(bundle) == []


def test_the_paths_start_at_the_current_directory_by_default(
    cli: Cli, release: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(release)
    _, found, _ = _evaluate(cli, release, "--verify-artifacts")
    monkeypatch.chdir(release.parent)
    _, lost, _ = _evaluate(cli, release, "--verify-artifacts")

    assert _errors(found) == []
    assert len(_errors(lost)) == len(
        {record["raw"]["artifact_path"] for record in lost["evidence"]}
    )


def test_enrich_keeps_the_lowered_verdict(cli: Cli, release: Path) -> None:
    """`enrich` derives the verdict again, and the artifacts are not there to compare."""
    from evidence_collector.application.bundle_file import load_bundle
    from evidence_collector.application.orchestrator import rederive_risk_verdict

    (release / _records(release)[0]["raw"]["artifact_path"]).unlink()
    _evaluate(cli, release, *_verify(release), "--risk-mode=epss-weighted")

    again = rederive_risk_verdict(load_bundle(release / "out" / "bundle.json"))

    assert again.summary.release_status.value == "conditional"


def test_collect_prints_the_digest_of_the_file_it_wrote(
    cli: Cli, tmp_path: Path, sample_release_root: Path
) -> None:
    output = tmp_path / "evidence.json"
    command = ["collect", *_ANCHOR, "--artifacts-dir", str(sample_release_root / "artifacts")]
    _, text, _ = cli(*command, "--output", output)
    first = hashlib.sha256(output.read_bytes()).hexdigest()
    _, events, _ = cli("--json-logs", *command, "--output", output)
    second = hashlib.sha256(output.read_bytes()).hexdigest()

    assert first in text
    assert json.loads(events.splitlines()[0])["sha256"] == second


def test_strict_inputs_stops_on_an_artifact_that_changed(cli: Cli, release: Path) -> None:
    name = _records(release)[0]["raw"]["artifact_path"]
    (release / name).unlink()

    code, _, err = cli(
        "evaluate",
        *_IDENTITY,
        *("--evidence", release / "evidence.json", "--output-dir", release / "out"),
        *_verify(release),
        "--strict-inputs",
    )

    assert code == 3
    assert "no bundle was written" in err
    assert not (release / "out").exists()
