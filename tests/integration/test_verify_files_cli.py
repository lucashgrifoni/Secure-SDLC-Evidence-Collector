"""``verify --artifact-root``, and what ``verify`` says when it compares nothing."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from tests.conftest import Cli

_IDENTITY = [
    *("--application", "payments-api", "--repository", "acme/payments-api"),
    *("--release-id", "2026.04.10", "--commit-sha", "abcdef1234567890"),
]
_WARNING = "Nothing was compared"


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


def _verify(cli: Cli, release: Path, root: Path | None = None) -> tuple[int, dict[str, Any]]:
    bundle = release / "out" / "bundle.json"
    code, out, err = cli("--json-logs", "verify", bundle, "--artifact-root", root or release)
    assert out, err
    artifacts: dict[str, Any] = json.loads(out)["artifacts"]
    return code, artifacts


def _edit(release: Path, artifact_path: str | None) -> None:
    """Give every record in the bundle another path, or no file at all."""
    path = release / "out" / "bundle.json"
    bundle = json.loads(path.read_text("utf-8"))
    for record in bundle["evidence"]:
        record["raw"] = artifact_path and {**record["raw"], "artifact_path": artifact_path}
    path.write_text(json.dumps(bundle), encoding="utf-8")


@pytest.mark.integration
def test_the_files_the_bundle_was_made_from_match(cli: Cli, release: Path) -> None:
    code, artifacts = _verify(cli, release)

    assert code == 0
    assert artifacts == {"evidence_count": 13, "mismatches": [], "not_checked": []}


@pytest.mark.integration
def test_a_changed_file_exits_two_and_a_missing_one_three(cli: Cli, release: Path) -> None:
    missing, changed, *_ = sorted((release / "artifacts").glob("*.*"))
    missing.unlink()
    code, artifacts = _verify(cli, release)
    assert code == 3
    assert [m["path"] for m in artifacts["mismatches"]] == [f"artifacts/{missing.name}"]
    assert "is not there" in artifacts["mismatches"][0]["reason"]

    changed.write_bytes(changed.read_bytes() + b"\n")
    code, artifacts = _verify(cli, release)
    assert code == 2
    reasons = {m["path"]: m["reason"] for m in artifacts["mismatches"]}
    assert "its SHA-256 differs" in reasons[f"artifacts/{changed.name}"]
    assert len(reasons) == 2


@pytest.mark.integration
def test_what_cannot_be_compared_is_not_a_match(cli: Cli, release: Path, tmp_path: Path) -> None:
    code, artifacts = _verify(cli, release, tmp_path)
    assert code == 3
    assert len(artifacts["mismatches"]) == 13

    _edit(release, "../outside.json")
    code, artifacts = _verify(cli, release)
    assert code == 3
    assert "outside the directory" in artifacts["mismatches"][0]["reason"]

    _edit(release, None)
    code, artifacts = _verify(cli, release)
    assert code == 3
    assert len(artifacts["not_checked"]) == 13


@pytest.mark.integration
def test_the_terminal_names_each_file(cli: Cli, release: Path) -> None:
    bundle = release / "out" / "bundle.json"
    options = ["--artifact-root", release]
    assert "artifacts: match · 13 of 13 evidence records" in cli("verify", bundle, *options)[1]

    changed = next(iter(sorted((release / "artifacts").glob("*.*"))))
    changed.write_bytes(b"{}")
    code, out, _ = cli("verify", bundle, *options)
    assert code == 2
    assert f"mismatch · artifacts/{changed.name}: the file is not the one" in out
    assert "artifacts: match" not in out

    _edit(release, None)
    code, out, _ = cli("verify", bundle, *options)
    assert code == 3
    assert out.count("names no file with a SHA-256") == 13


@pytest.mark.integration
def test_a_script_reads_whole_digests_on_a_narrow_terminal(
    cli: Cli, release: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bundle = release / "out" / "bundle.json"
    monkeypatch.setenv("COLUMNS", "40")
    digest = json.loads(cli("--json-logs", "verify", bundle)[1])["sha256"]

    assert cli("verify", bundle)[1].splitlines() == [digest]
    assert cli("verify", bundle, "--expected", digest)[1].splitlines() == [f"match · {digest}"]
    assert cli("verify", bundle, "--expected", "0" * 64)[1].splitlines() == [
        f"drift · actual={digest} · expected={'0' * 64}"
    ]


@pytest.mark.integration
def test_the_checks_are_added_up(cli: Cli, release: Path) -> None:
    bundle = release / "out" / "bundle.json"
    pin = cli("verify", bundle)[1].strip()
    options = ["--artifact-root", release, "--reports", "--consistency", "--expected"]
    assert cli("verify", bundle, *options, pin)[0] == 0
    assert cli("verify", bundle, *options, "0" * 64)[0] == 2

    (release / "out" / "report.md").write_text("# old\n", encoding="utf-8")
    assert cli("verify", bundle, *options, pin)[0] == 3
    next((release / "artifacts").glob("*.*")).write_bytes(b"{}")
    assert cli("verify", bundle, *options, pin)[0] == 2


@pytest.mark.integration
def test_a_bare_verify_says_that_it_compared_nothing(cli: Cli, release: Path) -> None:
    bundle = release / "out" / "bundle.json"

    code, out, err = cli("verify", bundle)
    assert code == 0
    assert len(out.split()) == 1, "a script reads the digest from stdout"
    assert _WARNING in err

    code, out, err = cli("--json-logs", "verify", bundle)
    assert (code, err) == (0, "")
    assert _WARNING in json.loads(out)["warnings"][0]


@pytest.mark.integration
@pytest.mark.parametrize("option", ["--reports", "--consistency", "--expected", "--artifact-root"])
def test_a_check_that_was_asked_for_gives_no_warning(cli: Cli, release: Path, option: str) -> None:
    bundle = release / "out" / "bundle.json"
    pin = cli("verify", bundle)[1].strip()
    values: dict[str, list[str | Path]] = {"--expected": [pin], "--artifact-root": [release]}
    arguments = [option, *values.get(option, [])]

    code, _, err = cli("verify", bundle, *arguments)
    assert (code, err) == (0, "")
    assert "warnings" not in json.loads(cli("--json-logs", "verify", bundle, *arguments)[1])


def test_the_help_says_what_the_digest_leaves_out(cli: Cli) -> None:
    text = " ".join(cli("verify", "--help")[1].replace("│", " ").split())

    assert "The digest leaves out the bundle id and the dates" in text
