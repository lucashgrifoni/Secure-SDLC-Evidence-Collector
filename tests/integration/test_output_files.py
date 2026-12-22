"""A command never replaces a file it read, and leaves nothing behind next to its output."""

from __future__ import annotations

import errno
import json
import logging
import os
import shutil
import stat
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from evidence_collector.cli.main import main
from evidence_collector.exporters import _atomic

_SAMPLE = Path("examples/sample_release").resolve()
_RELEASE = ["--release-id", "2026.04.10", "--commit-sha", "abcdef1234567890"]
_IDENTITY = ["--application", "payments-api", "--repository", "acme/payments-api", *_RELEASE]
_REFUSED = "is a file this command read, and the output would replace it"

Cli = Callable[..., tuple[int, str, str]]


@pytest.fixture
def cli(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Cli:
    """Run the console script in this process: `main` maps failures to exit codes."""

    def run(*args: str | Path) -> tuple[int, str, str]:
        monkeypatch.setattr(sys, "argv", ["sdlc-evidence", *map(str, args)])
        with pytest.raises(SystemExit) as stopped:
            main()
        captured = capsys.readouterr()
        code = stopped.value.code
        assert isinstance(code, int)
        return code, captured.out, " ".join(captured.err.split())

    return run


@pytest.fixture
def bundle(cli: Cli, tmp_path: Path) -> Path:
    output = tmp_path / "release"
    artifacts, attestations = _SAMPLE / "artifacts", _SAMPLE / "attestations"
    inputs = ["--artifacts-dir", artifacts, "--attestations-dir", attestations]
    code, _, _ = cli("run", *_IDENTITY, *inputs, "--output-dir", output)
    assert code == 0
    return output / "bundle.json"


@pytest.fixture
def artifacts(tmp_path: Path) -> Path:
    return Path(shutil.copytree(_SAMPLE / "artifacts", tmp_path / "artifacts"))


# ---------------------------------------------------------------------------
# The output is a file the command read
# ---------------------------------------------------------------------------

_EXPORTS = [
    pytest.param(["vex"], id="vex"),
    pytest.param(["sarif"], id="sarif"),
    pytest.param(["guac"], id="guac"),
    pytest.param(["statement"], id="statement"),
    pytest.param(["oscal", "--kind", "assessment-results", "--bundle"], id="oscal"),
]


@pytest.mark.integration
@pytest.mark.parametrize("command", _EXPORTS)
def test_an_export_never_replaces_the_bundle_it_reads(
    cli: Cli, bundle: Path, command: list[str]
) -> None:
    before = bundle.read_bytes()

    code, out, err = cli(*command, bundle, "--output", bundle)

    assert code == 3
    assert _REFUSED in err
    assert bundle.name in err
    assert out == ""
    assert bundle.read_bytes() == before
    assert cli("verify", bundle)[0] == 0
    assert sorted(p.name for p in bundle.parent.iterdir()) == [
        "bundle.json",
        "report.md",
        "summary.html",
    ]


@pytest.mark.integration
def test_oscal_never_replaces_the_catalog_it_reads(
    cli: Cli, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    shipped = Path("src/evidence_collector/controls/data/catalog.yaml").resolve()
    monkeypatch.chdir(tmp_path)
    shutil.copy(shipped, "own.yaml")

    assert cli("oscal", "--catalog", "own.yaml", "--output", "own.yaml")[0] == 3
    assert Path("own.yaml").read_bytes() == shipped.read_bytes()
    # A bundled catalog is named, not read from here, so this name is free.
    Path("out").mkdir()
    for _ in range(2):
        command = ["oscal", "--catalog", "catalog-ai.yaml", "--output", "out/catalog-ai.yaml"]
        assert cli(*command)[0] == 0


@pytest.mark.integration
def test_the_bundle_is_recognised_by_another_spelling_of_its_path(
    cli: Cli, bundle: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = bundle.read_bytes()
    monkeypatch.chdir(bundle.parent)
    spellings = [Path("bundle.json"), Path("..") / bundle.parent.name / "bundle.json"]
    if os.name == "nt":
        spellings.append(bundle.with_name("BUNDLE.JSON"))

    for spelling in spellings:
        assert cli("sarif", bundle, "--output", spelling)[0] == 3

    assert bundle.read_bytes() == before


@pytest.mark.integration
def test_the_bundle_is_recognised_behind_a_link(cli: Cli, bundle: Path) -> None:
    before = bundle.read_bytes()
    link = bundle.with_name("latest.json")
    try:
        link.symlink_to(bundle)
    except OSError:
        pytest.skip("this account cannot create symbolic links")

    assert cli("sarif", link, "--output", bundle)[0] == 3
    assert cli("sarif", link, "--output", link)[0] == 3

    assert bundle.read_bytes() == before


@pytest.mark.integration
def test_a_hard_link_in_another_folder_can_be_replaced(
    cli: Cli, bundle: Path, tmp_path: Path
) -> None:
    before = bundle.read_bytes()
    output = tmp_path / "bundle.json"
    os.link(bundle, output)

    assert cli("sarif", bundle, "--output", output)[0] == 0

    assert bundle.read_bytes() == before
    assert json.loads(output.read_bytes())["version"] == "2.1.0"


@pytest.mark.integration
def test_the_dsse_envelope_never_replaces_the_bundle(cli: Cli, bundle: Path) -> None:
    """`--dsse-envelope` writes a second file, named after `--output`."""
    source = bundle.with_name("release.dsse.json")
    bundle.rename(source)
    before = source.read_bytes()

    code, _, err = cli(
        "statement", source, "--dsse-envelope", "--output", bundle.with_name("release.json")
    )

    assert code == 3
    assert "release.dsse.json" in err
    assert _REFUSED in err
    assert source.read_bytes() == before
    assert not bundle.with_name("release.json").exists()


@pytest.mark.integration
def test_collect_never_replaces_the_evidence_it_reads(cli: Cli, artifacts: Path) -> None:
    sbom = artifacts / "sbom.cdx.json"
    before = sbom.read_bytes()

    code, out, err = cli("collect", *_RELEASE, "--artifacts-dir", artifacts, "--output", sbom)

    assert code == 3
    assert "sbom.cdx.json" in err
    assert _REFUSED in err
    assert out == ""
    assert sbom.read_bytes() == before


@pytest.mark.integration
def test_run_never_replaces_the_evidence_it_reads(cli: Cli, artifacts: Path) -> None:
    """`cosign --bundle bundle.json` is one tool that writes a file with this name."""
    evidence = artifacts / "bundle.json"
    shutil.copy(artifacts / "semgrep.sarif", evidence)
    before = evidence.read_bytes()

    code, _, err = cli("run", *_IDENTITY, "--artifacts-dir", artifacts, "--output-dir", artifacts)

    assert code == 3
    assert _REFUSED in err
    assert evidence.read_bytes() == before
    assert not (artifacts / "report.md").exists()
    assert not (artifacts / "summary.html").exists()


@pytest.mark.integration
@pytest.mark.parametrize("name", ["report.md", "summary.html"])
def test_run_replaces_a_file_that_gave_no_evidence(cli: Cli, artifacts: Path, name: str) -> None:
    (artifacts / name).write_text("previous", encoding="utf-8")

    code, _, err = cli("run", *_IDENTITY, "--artifacts-dir", artifacts, "--output-dir", artifacts)

    assert code == 2, err
    assert (artifacts / name).read_text(encoding="utf-8") != "previous"


@pytest.mark.integration
def test_run_never_replaces_an_attestation_or_a_waiver(cli: Cli, tmp_path: Path) -> None:
    waivers = tmp_path / "waivers"
    waivers.mkdir()
    waiver = waivers / "bundle.json"
    waiver.write_text(
        json.dumps(
            {
                "exception_id": "EXC-1",
                "control_id": "ORG-CODE-REVIEW",
                "approver": "appsec-lead@example.com",
                "approved_at": "2026-01-01T00:00:00Z",
                "expires_at": "2036-01-01T00:00:00Z",
                "justification": "Reviewed outside the repository.",
            }
        ),
        encoding="utf-8",
    )
    before = waiver.read_bytes()

    code, _, err = cli("run", *_IDENTITY, "--exceptions-dir", waivers, "--output-dir", waivers)

    assert code == 3
    assert _REFUSED in err
    assert waiver.read_bytes() == before


@pytest.mark.integration
def test_an_output_of_this_tool_in_an_input_directory_can_be_written_again(
    cli: Cli, artifacts: Path
) -> None:
    """The directory of the artifacts is a natural place for the results."""
    for _ in range(2):
        code, _, err = cli(
            "collect", *_RELEASE, "--artifacts-dir", artifacts, "--output", artifacts / "all.json"
        )
        assert code == 0, err
        code, _, err = cli(
            "run", *_IDENTITY, "--artifacts-dir", artifacts, "--output-dir", artifacts
        )
        assert code == 2, err


@pytest.mark.integration
def test_evaluate_can_still_write_over_its_evidence_file(cli: Cli, artifacts: Path) -> None:
    """The bundle carries the evidence list, so evaluating again in place loses nothing."""
    evidence = artifacts / "bundle.json"
    assert cli("collect", *_RELEASE, "--artifacts-dir", artifacts, "--output", evidence)[0] == 0
    collected = json.loads(evidence.read_bytes())["evidence"]
    assert collected

    for _ in range(2):
        code, _, err = cli(
            "evaluate", "--evidence", evidence, *_IDENTITY, "--output-dir", artifacts
        )
        assert code == 2, err
        assert json.loads(evidence.read_bytes())["evidence"] == collected


@pytest.mark.integration
def test_enrich_still_writes_the_bundle_in_place(cli: Cli, bundle: Path) -> None:
    feed = bundle.with_name("epss.csv")
    feed.write_text(
        "#model_version:v2026.03.14,score_date:2026-12-22T00:00:00+0000\n"
        "cve,epss,percentile\nCVE-2024-12345,0.5,0.9\n",
        encoding="utf-8",
    )

    assert cli("enrich", bundle, "--epss-feed", feed)[0] == 0
    assert cli("enrich", bundle, "--epss-feed", feed, "--output", bundle)[0] == 0
    assert "vulnerability_intelligence" in bundle.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# The output is a directory
# ---------------------------------------------------------------------------


@pytest.mark.integration
@pytest.mark.parametrize("command", [*_EXPORTS, pytest.param(["enrich"], id="enrich")])
def test_an_export_names_an_output_that_is_a_directory(
    cli: Cli, bundle: Path, tmp_path: Path, command: list[str]
) -> None:
    target = tmp_path / "taken"
    target.mkdir()
    (target / "keep.txt").write_text("mine", encoding="utf-8")

    code, _, err = cli(*command, bundle, "--output", target)

    assert code == 3
    assert "Output path exists as a directory" in err
    assert [p.name for p in target.iterdir()] == ["keep.txt"]


@pytest.mark.integration
def test_collect_names_an_output_that_is_a_directory(
    cli: Cli, artifacts: Path, tmp_path: Path
) -> None:
    target = tmp_path / "taken"
    target.mkdir()

    code, _, err = cli("collect", *_RELEASE, "--artifacts-dir", artifacts, "--output", target)

    assert code == 3
    assert "Output path exists as a directory" in err
    assert list(target.iterdir()) == []


# ---------------------------------------------------------------------------
# A read-only output on Windows
# ---------------------------------------------------------------------------


def _names(directory: Path) -> list[str]:
    return sorted(path.name for path in directory.iterdir())


@pytest.mark.integration
@pytest.mark.skipif(os.name != "nt", reason="only Windows refuses to delete a read-only file")
def test_a_read_only_output_leaves_no_copy_of_the_previous_verdict(
    cli: Cli, bundle: Path, caplog: pytest.LogCaptureFixture
) -> None:
    for name in ("bundle.json", "report.md"):
        bundle.with_name(name).chmod(stat.S_IREAD)

    with caplog.at_level(logging.WARNING):
        code, _, _ = cli(
            "run",
            *_IDENTITY,
            "--artifacts-dir",
            _SAMPLE / "artifacts",
            "--output-dir",
            bundle.parent,
        )

    assert code == 2
    assert json.loads(bundle.read_bytes())["summary"]["release_status"] == "not_ready"
    assert _names(bundle.parent) == ["bundle.json", "report.md", "summary.html"]
    assert caplog.records == []


def test_a_read_only_scratch_file_is_deleted_where_windows_refuses_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    backup = tmp_path / ".bundle.json~oabc123"
    backup.write_text("previous verdict", encoding="utf-8")
    backup.chmod(stat.S_IREAD)
    unlink = Path.unlink

    def as_windows(path: Path, missing_ok: bool = False) -> None:
        if not path.stat().st_mode & stat.S_IWRITE:
            raise PermissionError(errno.EACCES, "Access is denied", str(path))
        unlink(path, missing_ok=missing_ok)

    monkeypatch.setattr(_atomic, "_WINDOWS", True)
    monkeypatch.setattr(Path, "unlink", as_windows)

    _atomic._unlink_quietly(backup)

    assert _names(tmp_path) == []
    assert caplog.records == []


# ---------------------------------------------------------------------------
# A path that is too long for Windows
# ---------------------------------------------------------------------------


def _long_folder(tmp_path: Path, length: int) -> Path:
    """A folder in which `bundle.json` has a full path of `length` characters."""
    if os.name != "nt":
        pytest.skip("the limit is of Windows")
    folder = tmp_path / ("L" * (length - len(str(tmp_path)) - len("//bundle.json")))
    folder.mkdir()
    assert len(str(folder / "bundle.json")) == length
    try:
        (folder / ("x" * 40)).touch()
    except OSError:
        pass
    else:
        pytest.skip("long paths are on in this Windows")
    return folder


def _run_into(cli: Cli, folder: Path) -> tuple[int, str]:
    attestations = _SAMPLE / "attestations"
    code, _, err = cli(
        "run", *_IDENTITY, "--attestations-dir", attestations, "--output-dir", folder
    )
    return code, err


@pytest.mark.integration
def test_the_longest_output_path_windows_accepts(cli: Cli, tmp_path: Path) -> None:
    folder = _long_folder(tmp_path, 249)

    code, err = _run_into(cli, folder)

    assert code == 2, err
    assert _names(folder) == ["bundle.json", "report.md", "summary.html"]


@pytest.mark.integration
@pytest.mark.parametrize("length", [250, 255])
def test_an_output_path_past_the_windows_limit_is_explained(
    cli: Cli, tmp_path: Path, length: int
) -> None:
    folder = _long_folder(tmp_path, length)

    code, err = _run_into(cli, folder)

    assert code == 3
    assert "too long for Windows" in err
    assert "259" in err
    assert _names(folder) == []


@pytest.mark.parametrize("failing", ["lock", "scratch"])
def test_a_missing_file_error_for_a_long_path_says_that_it_is_long(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failing: str
) -> None:
    """Windows without long paths answers `No such file or directory`."""
    long_name = str(tmp_path / ("n" * 300))

    def refuse(*args: object, **kwargs: object) -> None:
        raise FileNotFoundError(errno.ENOENT, "No such file or directory", long_name)

    monkeypatch.setattr(_atomic, "_WINDOWS", True)
    monkeypatch.setattr(_atomic, "_acquire" if failing == "lock" else "_stage", refuse)

    for write in (
        lambda: _atomic.write_atomic(tmp_path / "out.json", "{}"),
        lambda: _atomic.write_all_or_nothing({tmp_path / "out.json": "{}"}),
    ):
        with pytest.raises(OSError, match=rf"too long for Windows.*{len(long_name)}") as raised:
            write()
        assert raised.value.errno == errno.ENAMETOOLONG
        assert not isinstance(raised.value, FileNotFoundError)


def test_a_missing_file_error_for_a_short_path_stays_as_it_is(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(*args: object, **kwargs: object) -> None:
        raise FileNotFoundError(errno.ENOENT, "No such file or directory", "gone")

    monkeypatch.setattr(_atomic, "_WINDOWS", True)
    monkeypatch.setattr(_atomic, "_stage", refuse)

    with pytest.raises(FileNotFoundError, match="No such file or directory"):
        _atomic.write_atomic(tmp_path / "out.json", "{}")
