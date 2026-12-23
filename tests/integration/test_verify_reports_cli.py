"""``verify --reports``: whether report.md and summary.html are the ones of the bundle."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from evidence_collector import __version__
from tests.conftest import Cli

_SAMPLE = Path("examples/sample_release")
_NAMES = ("report.md", "summary.html")


@pytest.fixture
def release(cli: Cli, tmp_path: Path) -> Path:
    """The output folder of one release that is not ready."""
    folder = tmp_path / "out"
    code, _, err = cli(
        "run",
        *("--application", "payments-api", "--repository", "acme/payments-api"),
        *("--release-id", "2026.04.10", "--commit-sha", "abcdef1234567890"),
        *("--artifacts-dir", _SAMPLE / "artifacts", "--output-dir", folder),
    )
    assert code in (0, 2), err
    return folder


def _verify(cli: Cli, folder: Path, *options: str) -> tuple[int, dict[str, str], str]:
    """The exit code, the state of each report and the whole output."""
    code, out, err = cli("--json-logs", "verify", folder / "bundle.json", *options)
    events = [json.loads(line) for line in out.splitlines()]
    states = {r["file"]: r["state"] for event in events for r in event.get("reports", [])}
    return code, states, out + err


def _edit(path: Path, old: str, new: str) -> None:
    text = path.read_text("utf-8")
    assert old in text
    path.write_text(text.replace(old, new), encoding="utf-8", newline="\n")


@pytest.mark.integration
def test_both_reports_name_the_version_and_the_digest(cli: Cli, release: Path) -> None:
    code, digest, _ = cli("verify", release / "bundle.json")

    assert code == 0
    for name in _NAMES:
        text = (release / name).read_text("utf-8")
        assert f"sha256:{digest.strip()}" in text
        assert __version__ in text


@pytest.mark.integration
def test_the_reports_of_the_bundle_match(cli: Cli, release: Path) -> None:
    code, states, _ = _verify(cli, release, "--reports")

    assert (code, states) == (0, dict.fromkeys(_NAMES, "match"))


@pytest.mark.integration
@pytest.mark.parametrize(
    ("name", "old", "new"),
    [("report.md", "`not_ready`", "`ready`"), ("summary.html", "Not ready", "Ready")],
)
def test_an_edited_verdict_is_a_mismatch(
    cli: Cli, release: Path, name: str, old: str, new: str
) -> None:
    _edit(release / name, old, new)

    code, states, _ = _verify(cli, release, "--reports")

    assert code == 2
    assert states == dict.fromkeys(_NAMES, "match") | {name: "mismatch"}


@pytest.mark.integration
def test_the_reports_of_another_release_are_a_mismatch(cli: Cli, release: Path) -> None:
    _edit(release / "bundle.json", '"2026.04.10"', '"2026.04.11"')

    code, states, _ = _verify(cli, release, "--reports")

    assert (code, states) == (2, dict.fromkeys(_NAMES, "mismatch"))


@pytest.mark.integration
def test_line_endings_do_not_count(cli: Cli, release: Path) -> None:
    for name in _NAMES:
        path = release / name
        path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))

    code, states, _ = _verify(cli, release, "--reports")

    assert (code, states) == (0, dict.fromkeys(_NAMES, "match"))


@pytest.mark.integration
def test_a_report_with_the_same_content_from_another_version_matches(
    cli: Cli, release: Path
) -> None:
    for name in _NAMES:
        _edit(release / name, __version__, "99.1.0")

    code, states, _ = _verify(cli, release, "--reports")

    assert (code, states) == (0, dict.fromkeys(_NAMES, "match"))


@pytest.mark.integration
def test_a_report_that_another_version_wrote_differently_is_not_compared(
    cli: Cli, release: Path
) -> None:
    """The difference may be the version's, so it is neither a match nor a mismatch."""
    _edit(release / "report.md", __version__, "99.1.0")
    _edit(release / "report.md", "# Secure SDLC Evidence Report", "# Evidence Report")

    code, states, output = _verify(cli, release, "--reports")

    assert code == 3
    assert states == {"report.md": "not_compared", "summary.html": "match"}
    assert "99.1.0" in output


@pytest.mark.integration
def test_a_report_without_a_version_is_not_compared(cli: Cli, release: Path) -> None:
    (release / "report.md").write_bytes(b"# An old report \xff\n")

    code, states, _ = _verify(cli, release, "--reports")

    assert code == 3
    assert states == {"report.md": "not_compared", "summary.html": "match"}


@pytest.mark.integration
def test_a_mismatch_comes_before_a_report_that_was_not_compared(cli: Cli, release: Path) -> None:
    (release / "report.md").write_text("# An old report\n", encoding="utf-8")
    _edit(release / "summary.html", "Not ready", "Ready")

    code, states, _ = _verify(cli, release, "--reports")

    assert (code, states) == (2, {"report.md": "not_compared", "summary.html": "mismatch"})


@pytest.mark.integration
def test_one_report_is_enough_and_none_is_an_input_error(cli: Cli, release: Path) -> None:
    (release / "report.md").unlink()
    code, states, _ = _verify(cli, release, "--reports")
    assert (code, states) == (0, {"summary.html": "match"})

    (release / "summary.html").unlink()
    code, states, output = _verify(cli, release, "--reports")
    assert (code, states) == (3, {})
    assert "report.md" in output
    assert "summary.html" in output


@pytest.mark.integration
def test_the_pin_and_the_reports_are_both_checked(cli: Cli, release: Path) -> None:
    pin = cli("verify", release / "bundle.json")[1].strip()

    code, states, _ = _verify(cli, release, "--reports", "--expected", pin)
    assert (code, states) == (0, dict.fromkeys(_NAMES, "match"))

    code, states, _ = _verify(cli, release, "--reports", "--expected", "0" * 64)
    assert (code, states) == (2, dict.fromkeys(_NAMES, "match"))


@pytest.mark.integration
def test_the_terminal_names_each_report(cli: Cli, release: Path) -> None:
    _edit(release / "report.md", "`not_ready`", "`ready`")

    code, out, _ = cli("verify", release / "bundle.json", "--reports")

    assert code == 2
    assert "report.md" in out
    assert "summary.html" in out
    assert "mismatch" in out


@pytest.mark.integration
def test_without_the_option_the_reports_are_not_read(cli: Cli, release: Path) -> None:
    _edit(release / "report.md", "`not_ready`", "`ready`")

    code, states, _ = _verify(cli, release)

    assert (code, states) == (0, {})


@pytest.mark.integration
def test_the_reports_that_enrich_writes_again_match(
    cli: Cli, release: Path, tmp_path: Path
) -> None:
    feed = tmp_path / "kev.json"
    feed.write_text(
        '{"catalogVersion": "2026.12.23", "dateReleased": "2026-12-23T00:00:00Z",'
        ' "vulnerabilities": [{"cveID": "CVE-2024-0001", "dateAdded": "2024-01-01"}]}',
        encoding="utf-8",
    )
    bundle = release / "bundle.json"
    code, _, err = cli("enrich", bundle, "--kev-feed", feed, "--output", bundle)
    assert code == 0, err

    code, states, _ = _verify(cli, release, "--reports")

    assert (code, states) == (0, dict.fromkeys(_NAMES, "match"))
