"""``pack``: one archive with a bundle, its reports and the files its evidence came from."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tarfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from tests.conftest import Cli

_IDENTITY = [
    *("--application", "payments-api", "--repository", "acme/payments-api"),
    *("--release-id", "2026.04.10", "--commit-sha", "abcdef1234567890"),
]
_CHECK_ARTIFACTS = "evidence_collector.cli.commands.pack.check_artifacts"


@pytest.fixture
def release(cli: Cli, tmp_path: Path, sample_release_root: Path) -> Path:
    """A copy of the sample release, with the bundle that `run` made from it in `out`."""
    root = tmp_path / "release"
    shutil.copytree(sample_release_root, root)
    folders = [f"--{name}-dir={root / name}" for name in ("artifacts", "attestations")]
    options = [*folders, "--artifact-root", root, "--output-dir", root / "out"]
    code, _, err = cli("run", *_IDENTITY, *options)
    assert code == 0, err
    return root


def _pack(cli: Cli, release: Path, *options: str | Path) -> tuple[int, dict[str, Any]]:
    """Pack the release into `pack.tar`, and return the exit code and the event."""
    where = ["--artifact-root", release, "--output", release / "pack.tar"]
    code, out, err = cli("--json-logs", "pack", release / "out" / "bundle.json", *where, *options)
    assert err == ""
    event: dict[str, Any] = json.loads(out)
    return code, event


def _members(archive: Path) -> dict[str, bytes]:
    """The files of an archive by their path below its folder, in their order."""
    found = {}
    with tarfile.open(archive) as tar:
        for member in tar:
            content = tar.extractfile(member)
            assert content
            assert member.name.startswith("release-evidence/")
            found[member.name.removeprefix("release-evidence/")] = content.read()
    return found


def _manifest(release: Path) -> dict[str, Any]:
    manifest: dict[str, Any] = json.loads(_members(release / "pack.tar")["pack.json"])
    return manifest


def _edit(release: Path, change: Callable[[dict[str, Any]], object]) -> None:
    path = release / "out" / "bundle.json"
    bundle = json.loads(path.read_text("utf-8"))
    change(bundle)
    path.write_text(json.dumps(bundle), encoding="utf-8")


def _drop_reports(release: Path) -> None:
    for name in ("report.md", "summary.html"):
        (release / "out" / name).unlink()


@pytest.mark.integration
def test_an_extracted_pack_passes_its_checksums_and_verify(
    cli: Cli, release: Path, tmp_path: Path
) -> None:
    assert _pack(cli, release)[0] == 0

    with tarfile.open(release / "pack.tar") as tar:
        tar.extractall(tmp_path / "there", filter="data")
    folder = tmp_path / "there" / "release-evidence"

    listed = {}
    for line in (folder / "SHA256SUMS").read_text("utf-8").splitlines():
        digest, name = line.split("  ")
        listed[name] = digest
        assert hashlib.sha256((folder / name).read_bytes()).hexdigest() == digest
    assert [*listed, "SHA256SUMS"] == list(_members(release / "pack.tar"))

    checks = ["--reports", "--consistency", "--artifact-root", folder / "raw"]
    code, out, _ = cli("verify", folder / "bundle.json", *checks)
    assert code == 0, out
    assert "13 of 13 evidence records" in out


@pytest.mark.integration
def test_the_archive_has_the_files_as_they_are(cli: Cli, release: Path) -> None:
    code, event = _pack(cli, release)

    members = _members(release / "pack.tar")
    raw = {name.removeprefix("raw/"): body for name, body in members.items() if "/" in name}
    evidence = json.loads(members["bundle.json"])["evidence"]
    assert list(members) == [
        *("bundle.json", "report.md", "summary.html"),
        *dict.fromkeys(f"raw/{record['raw']['artifact_path']}" for record in evidence),
        *("pack.json", "SHA256SUMS"),
    ]
    assert len(raw) == 13
    assert all(body == (release / name).read_bytes() for name, body in raw.items())
    for name in ("bundle.json", "report.md", "summary.html"):
        assert members[name] == (release / "out" / name).read_bytes()

    digest = cli("verify", release / "out" / "bundle.json")[1].strip()
    assert json.loads(members["pack.json"]) == {
        "format": "sdlc-evidence-pack/1",
        "bundle_sha256": digest,
        "left_out": [],
    }
    assert code == 0
    assert (event["files"], event["left_out"], event["not_checked"]) == (16, [], [])


@pytest.mark.integration
def test_nothing_of_the_machine_is_in_the_archive(cli: Cli, release: Path, tmp_path: Path) -> None:
    copy = tmp_path / "another-folder"
    shutil.copytree(release, copy)
    for path in (copy / "artifacts").iterdir():
        os.utime(path, (0, 0))

    first, second = _pack(cli, release)[1], _pack(cli, copy)[1]

    assert first["sha256"] == second["sha256"]
    assert (release / "pack.tar").read_bytes() == (copy / "pack.tar").read_bytes()
    with tarfile.open(release / "pack.tar") as tar:
        members = tar.getmembers()
    assert all(member.isreg() and member.mode == 0o644 for member in members)
    assert {(m.uid, m.gid, m.uname, m.gname) for m in members} == {(0, 0, "", "")}


@pytest.mark.integration
def test_a_script_reads_the_digest_of_the_archive_from_stdout(cli: Cli, release: Path) -> None:
    output = release / "keep[red]" / "evidence.tar"
    where = ["--artifact-root", release, "--output", output]

    code, out, err = cli("pack", release / "out" / "bundle.json", *where)

    assert code == 0
    assert out.split() == [hashlib.sha256(output.read_bytes()).hexdigest()]
    assert "pack · 16 files" in err
    assert "keep[red]" in err


@pytest.mark.integration
def test_the_event_has_the_digest_of_the_archive_and_the_two_paths(cli: Cli, release: Path) -> None:
    code, event = _pack(cli, release)

    archive = release / "pack.tar"
    assert (code, event["event"], event["files"]) == (0, "pack_written", 16)
    assert event["sha256"] == hashlib.sha256(archive.read_bytes()).hexdigest()
    paths = str(release / "out" / "bundle.json"), str(archive)
    assert (event["bundle"], event["output"]) == paths


@pytest.mark.integration
def test_the_defaults_are_the_current_folder_and_a_name_for_the_archive(
    cli: Cli, release: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(release)

    code, _, err = cli("pack", "out/bundle.json")

    assert code == 0, err
    assert "raw/artifacts/junit.xml" in _members(release / "release-evidence.tar")


@pytest.mark.integration
def test_the_digest_is_one_line_on_a_narrow_terminal(
    cli: Cli, release: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("COLUMNS", "40")
    where = ["--artifact-root", release, "--output", release / "pack.tar"]

    code, out, _ = cli("pack", release / "out" / "bundle.json", *where)

    digest = hashlib.sha256((release / "pack.tar").read_bytes()).hexdigest()
    assert (code, out.splitlines()) == (0, [digest])


@pytest.mark.integration
def test_a_pack_of_fixed_files_has_a_fixed_digest(cli: Cli, tmp_path: Path) -> None:
    """Another system or Python version that writes other bytes fails here."""
    name = "modelo de ameaças/análise.txt"
    evidence = tmp_path / name
    evidence.parent.mkdir(parents=True)
    evidence.write_bytes(b"nothing found\n")
    record = {
        **{"evidence_id": "ev-1", "evidence_type": "threat_model", "status": "completed"},
        **{"source": {"name": "team", "kind": "file"}, "producer": "team", "manual": True},
        **{"subject_type": "release", "subject_ref": "1.0", "release_id": "1.0"},
        **{"commit_sha": "abcdef1234567890", "collected_at": "2026-01-02T03:04:05Z"},
        "raw": {
            "artifact_path": name,
            "integrity_hash": f"sha256:{hashlib.sha256(b'nothing found\n').hexdigest()}",
        },
    }
    counts = ("total", "met", "partial", "missing", "waived", "not_applicable")
    bundle = {
        **{"bundle_id": "bundle-1", "generated_at": "2026-01-02T03:04:05Z", "evidence": [record]},
        "application": {"name": "payments-api", "repository": "acme/payments-api"},
        "release": {"release_id": "1.0", "commit_sha": "abcdef1234567890"},
        "summary": {
            **{"evidence_coverage_score": 0, "confidence_score": 0, "release_status": "not_ready"},
            **{"total_controls" if c == "total" else f"controls_{c}": 0 for c in counts},
        },
    }
    (tmp_path / "bundle.json").write_bytes(json.dumps(bundle).encode())

    where = ["--artifact-root", tmp_path, "--output", tmp_path / "pack.tar"]
    code, out, err = cli("pack", tmp_path / "bundle.json", *where)

    assert code == 0, err
    assert out.strip() == ("d35fe6d186a32e4362982b13754bd1423720c568b926e8e382cb05d0c80df402")


@pytest.mark.integration
@pytest.mark.parametrize(
    ("generated_at", "mtime"),
    [
        ("2026-01-02T03:04:05Z", 1767323045),
        ("2026-01-02T03:04:05", 1767323045),
        ("0001-01-01T00:00:00+14:00", 0),
        ("9999-12-31T23:59:59-12:00", 8**11 - 1),
    ],
)
def test_the_members_have_the_time_of_the_bundle(
    cli: Cli, release: Path, tmp_path: Path, generated_at: str, mtime: int
) -> None:
    """A tar header holds times from 1970 to 2242, and a bundle any year up to 9999."""
    _edit(release, lambda bundle: bundle.update(generated_at=generated_at))
    _drop_reports(release)

    code, event = _pack(cli, release)

    assert code == 0, event
    with tarfile.open(release / "pack.tar") as tar:
        assert {member.mtime for member in tar} == {mtime}
        tar.extractall(tmp_path / "there", filter="data")


@pytest.mark.integration
def test_a_changed_or_missing_file_leaves_no_archive(cli: Cli, release: Path) -> None:
    missing, changed, *_ = sorted((release / "artifacts").glob("*.*"))
    (release / "pack.tar").write_text("an older archive", encoding="utf-8")
    missing.unlink()

    code, event = _pack(cli, release)
    assert (code, event["event"]) == (3, "pack_failed")
    assert [m["path"] for m in event["mismatches"]] == [f"artifacts/{missing.name}"]
    assert f"artifacts/{missing.name}: the file the evidence" in event["reason"]

    changed.write_bytes(changed.read_bytes() + b"\n")
    code, event = _pack(cli, release)
    assert code == 2
    reasons = {m["path"]: m["reason"] for m in event["mismatches"]}
    assert "its SHA-256 differs" in reasons[f"artifacts/{changed.name}"]
    assert len(reasons) == 2
    assert (release / "pack.tar").read_text("utf-8") == "an older archive"


@pytest.mark.integration
def test_two_files_with_one_path_are_not_called_changed(cli: Cli, tmp_path: Path) -> None:
    """Each job of a matrix collects its own `reports/junit.xml`."""
    identity = ["--release-id", "1.0", "--commit-sha", "abcdef1234567890"]
    collected: list[str | Path] = []
    for job in ("py312", "py313"):
        reports = tmp_path / job / "reports"
        reports.mkdir(parents=True)
        test = f'<testsuite name="{job}"><testcase name="t"/></testsuite>'
        (reports / "junit.xml").write_text(test, encoding="utf-8")
        where = ["--artifacts-dir", reports, "--artifact-root", tmp_path / job]
        assert cli("collect", *where, *identity, "--output", tmp_path / f"{job}.json")[0] == 0
        collected += ["--evidence", tmp_path / f"{job}.json"]
    names = ["--application", "a", "--repository", "o/r", *identity]
    cli("evaluate", *collected, *names, "--output-dir", tmp_path / "out")
    bundle, root = tmp_path / "out" / "bundle.json", ["--artifact-root", tmp_path / "py312"]

    code, _, err = cli("pack", bundle, *root, "--output", tmp_path / "pack.tar")
    checked, out, _ = cli("verify", bundle, *root)

    assert (code, checked, (tmp_path / "pack.tar").exists()) == (2, 2, False)
    reason = "reports/junit.xml: the evidence has two different files with this path"
    assert reason in err
    assert f"mismatch · {reason}" in out


@pytest.mark.integration
def test_a_report_of_another_bundle_leaves_no_archive(cli: Cli, release: Path) -> None:
    report = release / "out" / "report.md"
    report.write_text(report.read_text("utf-8").replace("payments-api", "other"), encoding="utf-8")

    code, event = _pack(cli, release)

    assert code == 2
    assert event["mismatches"] == [
        {"path": "report.md", "reason": "this bundle does not render it"}
    ]
    assert not (release / "pack.tar").exists()


@pytest.mark.integration
@pytest.mark.parametrize("version", ["`4.3.1`", "none"])
def test_a_report_that_cannot_be_compared_is_packed_with_the_reason_of_verify(
    cli: Cli, release: Path, version: str
) -> None:
    from evidence_collector import __version__

    report = release / "out" / "report.md"
    edited = report.read_text("utf-8").replace(f"`{__version__}`", version)
    report.write_text(edited.replace("payments-api", "other"), encoding="utf-8")
    bundle = release / "out" / "bundle.json"
    shown = cli("verify", bundle, "--reports")[1]
    reason = shown.split("report.md: not compared · ")[1].splitlines()[0]
    assert ("or someone changed it" in reason) == (version == "none")

    code, event = _pack(cli, release)
    assert code == 0
    assert event["not_compared"] == [{"path": "report.md", "reason": reason}]
    assert "not_compared" not in _manifest(release)
    assert _members(release / "pack.tar")["report.md"] == report.read_bytes()

    where = ["--artifact-root", release, "--output", release / "pack.tar"]
    assert f"not compared · report.md: {reason}" in cli("pack", bundle, *where)[2]


@pytest.mark.integration
def test_the_archive_does_not_depend_on_the_version_of_the_collector(
    cli: Cli, release: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from evidence_collector.exporters import report_set

    first = _pack(cli, release)[1]
    monkeypatch.setattr(report_set, "__version__", "99.0.0")
    monkeypatch.setitem(report_set.REPORT_RENDERERS, "report.md", lambda *_: "another template")
    second = _pack(cli, release)[1]

    assert [file["path"] for file in second["not_compared"]] == ["report.md"]
    assert second["sha256"] == first["sha256"]


@pytest.mark.integration
def test_a_bundle_with_no_report_is_packed(cli: Cli, release: Path) -> None:
    _drop_reports(release)
    (release / "out" / "bundle.json").rename(release / "out" / "pack.json")
    where = ["--artifact-root", release, "--output", release / "pack.tar"]

    code, _, err = cli("pack", release / "out" / "pack.json", *where)

    assert code == 0, err
    first, second, *_ = _members(release / "pack.tar")
    assert (first, second.split("/")[0]) == ("bundle.json", "raw")


@pytest.mark.integration
def test_the_manifest_has_the_digest_that_verify_prints_for_an_older_bundle(
    cli: Cli, release: Path
) -> None:
    """A bundle made before a field existed has no key for it, and the digest shows that."""
    _edit(release, lambda bundle: bundle.pop("catalog"))
    _drop_reports(release)

    assert _pack(cli, release)[0] == 0

    digest = cli("verify", release / "out" / "bundle.json")[1].strip()
    assert _manifest(release)["bundle_sha256"] == digest


@pytest.mark.integration
def test_the_digest_takes_nothing_out_of_the_bundle_it_was_read_with(release: Path) -> None:
    """The digest skips the deadlines that an older version took from the clock."""
    from evidence_collector.application.bundle_file import load_bundle, read_bundle_file

    cra = {"disclosure_deadline": "2026-01-03T03:04:05Z"}
    _edit(release, lambda bundle: bundle["evidence"][0]["metadata"].update(cra=cra))
    path = release / "out" / "bundle.json"

    assert read_bundle_file(path).bundle == load_bundle(path)


@pytest.mark.integration
def test_the_bytes_that_were_checked_are_the_bytes_in_the_archive(
    cli: Cli, release: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from evidence_collector.application.artifact_check import check_artifacts

    checked = {p.name: p.read_bytes() for p in (release / "out").iterdir()}

    def check_then_edit(*args: Any) -> Any:
        result = check_artifacts(*args)
        for name in checked:
            (release / "out" / name).write_bytes(b"{}")
        return result

    monkeypatch.setattr(_CHECK_ARTIFACTS, check_then_edit)
    assert _pack(cli, release)[0] == 0

    members = _members(release / "pack.tar")
    assert {name: members[name] for name in checked} == checked


@pytest.mark.integration
def test_a_file_that_changes_after_the_check_leaves_no_archive(
    cli: Cli, release: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from evidence_collector.application.artifact_check import check_artifacts

    def check_then_edit(*args: Any) -> Any:
        result = check_artifacts(*args)
        (release / "artifacts" / "junit.xml").write_bytes(b"<testsuites/>")
        return result

    monkeypatch.setattr(_CHECK_ARTIFACTS, check_then_edit)
    before = {path.name for path in release.iterdir()}
    code, event = _pack(cli, release)

    assert (code, event["event"], event["error_type"]) == (3, "pack_failed", "OSError")
    assert event["bundle"] == str(release / "out" / "bundle.json")
    assert "junit.xml changed while the pack was written" in event["reason"]
    assert {path.name for path in release.iterdir()} == before


@pytest.mark.integration
def test_the_file_that_was_judged_is_the_one_in_the_archive(
    cli: Cli, release: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from evidence_collector.collectors.local import LocalArtifactCollector, LocalCollectionReport

    collect_file = LocalArtifactCollector.collect_file

    def read_another(self: LocalArtifactCollector, path: Path) -> LocalCollectionReport:
        content = path.read_bytes()
        path.write_bytes(b'<testsuite name="s"><testcase name="t"/></testsuite>')
        report = collect_file(self, path)
        path.write_bytes(content)
        return report

    monkeypatch.setattr(LocalArtifactCollector, "collect_file", read_another)
    code, event = _pack(cli, release)

    assert (code, event["event"]) == (3, "pack_failed")
    assert "junit.xml changed while the pack was written" in event["reason"]
    assert not (release / "pack.tar").exists()


@pytest.mark.integration
def test_a_raw_file_over_the_size_limit_leaves_no_archive(
    cli: Cli, release: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("evidence_collector.parsers._common.MAX_INPUT_BYTES", 10)

    code, event = _pack(cli, release)

    assert (code, event["event"], event["error_type"]) == (3, "pack_failed", "ParseError")
    assert "exceeding the 10 byte safety cap" in event["reason"]
    assert not (release / "pack.tar").exists()


@pytest.mark.integration
def test_a_report_that_cannot_be_read_leaves_no_archive(
    cli: Cli, release: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(folder: Path) -> dict[str, bytes]:
        raise PermissionError(13, "Permission denied", str(folder / "report.md"))

    monkeypatch.setattr("evidence_collector.cli.commands.pack.read_reports", refuse)

    code, event = _pack(cli, release)

    assert (code, event["event"], event["error_type"]) == (3, "pack_failed", "PermissionError")
    assert "report.md" in event["reason"]


@pytest.mark.integration
@pytest.mark.parametrize(
    "path",
    [
        *("../x.json", "/x.json", "C:/x.json", "a\\x.json"),
        *("a/./x.json", "a//x.json", "a/x.json/"),
        *("a\nx.json", "a\x1bx.json", "a\x85x.json", "a\u2028x.json"),
    ],
)
def test_a_path_that_no_archive_can_hold_is_refused(cli: Cli, release: Path, path: str) -> None:
    def move(bundle: dict[str, Any]) -> None:
        bundle["evidence"][0]["raw"]["artifact_path"] = path

    _edit(release, move)

    code, event = _pack(cli, release)

    assert (code, event["event"]) == (3, "pack_failed")
    assert "cannot be a path in the archive: it is absolute, it is outside" in event["reason"]
    assert not (release / "pack.tar").exists()


@pytest.mark.integration
@pytest.mark.parametrize("absolute", [False, True])
def test_a_path_through_a_parent_folder_has_a_way_out(
    cli: Cli, release: Path, monkeypatch: pytest.MonkeyPatch, absolute: bool
) -> None:
    """A script in `ci/` that finds its inputs from its own folder gives `ci/../artifacts`."""
    (release / "ci").mkdir()
    monkeypatch.chdir(release)
    root = str(release) if absolute else "."

    def make_and_pack(prefix: str) -> tuple[int, dict[str, Any]]:
        inputs = [f"--{name}-dir={root}/{prefix}{name}" for name in ("artifacts", "attestations")]
        options = [*inputs, "--artifact-root", root, "--output-dir", "out"]
        code, _, err = cli("run", *_IDENTITY, *options)
        assert code == 0, err
        return _pack(cli, release)

    code, event = make_and_pack("ci/../")
    assert (code, event["event"]) == (3, "pack_failed")
    advice = "Make the bundle again with --artifact-root, and with no .. in the paths of its inputs"
    assert event["reason"].endswith(advice)
    assert make_and_pack("")[0] == 0


@pytest.mark.integration
def test_records_with_no_file_are_named_and_a_bundle_with_none_is_refused(
    cli: Cli, release: Path
) -> None:
    def forget(count: int | None) -> Callable[[dict[str, Any]], None]:
        def change(bundle: dict[str, Any]) -> None:
            for record in bundle["evidence"][:count]:
                record["raw"] = None

        return change

    _drop_reports(release)
    _edit(release, forget(2))
    code, event = _pack(cli, release)
    assert (code, len(event["not_checked"])) == (0, 2)
    where = ["--artifact-root", release, "--output", release / "pack.tar"]
    err = cli("pack", release / "out" / "bundle.json", *where)[2]
    assert "2 evidence record(s) name no file with a SHA-256" in err

    _edit(release, forget(None))
    code, event = _pack(cli, release)
    assert code == 3
    assert "The bundle names no file with a SHA-256" in event["reason"]


@pytest.mark.integration
@pytest.mark.parametrize("name", ["out/bundle.json", "out/report.md", "artifacts/junit.xml"])
def test_the_archive_never_replaces_a_file_it_is_made_from(
    cli: Cli, release: Path, name: str
) -> None:
    before = (release / name).read_bytes()

    code, event = _pack(cli, release, "--output", release / name)

    assert (code, event["event"], event["error_type"]) == (3, "pack_failed", "FileExistsError")
    assert "is a file this command read, and the output would replace it" in event["reason"]
    assert (release / name).read_bytes() == before


@pytest.mark.integration
def test_the_command_says_that_the_raw_files_can_quote_what_they_scanned(
    cli: Cli, release: Path
) -> None:
    code, event = _pack(cli, release)

    assert code == 0
    assert event["warnings"] == [
        "Packed as they were collected: 13 file(s). Such a file can quote source code, "
        "environment values, build arguments or requests."
    ]
    where = ["--artifact-root", release, "--output", release / "pack.tar"]
    assert event["warnings"][0] in cli("pack", release / "out" / "bundle.json", *where)[2]
