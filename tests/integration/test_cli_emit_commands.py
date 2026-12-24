"""Integration coverage for the bundle-emitting CLI commands.

`test_cli_more_commands.py` covers compare/oscal/schema/plugins/doctor/
exceptions. This file fills in the four commands that take an existing
bundle and emit a derived artifact — they were the thinnest-covered part
of the CLI surface:

- `statement` — wrap a bundle as an in-toto Statement v1 (+ predicate-type
  validation and the optional DSSE envelope)
- `vex` — emit an OpenVEX document (+ bad --policy rejection)
- `guac` — emit a GUAC-collector container (+ malformed-bundle exit code)
- `enrich` — attach EPSS + CISA KEV intelligence (KEV/EPSS-empty path)

Tests use Typer's CliRunner to avoid spawning subprocesses.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest import mock

import pytest
from typer.testing import CliRunner

from evidence_collector.cli.main import app
from evidence_collector.domain.models import EvidenceBundle
from tests.conftest import Cli


@pytest.fixture
def runner() -> CliRunner:
    return CliRunner()


@pytest.fixture
def sample_bundle(runner: CliRunner, tmp_path: Path, sample_release_root: Path) -> Path:
    """Generate a sample bundle once and reuse it across the emit commands."""
    out = tmp_path / "sample"
    result = runner.invoke(
        app,
        [
            "run",
            "--application",
            "payments-api",
            "--repository",
            "acme/payments-api",
            "--release-id",
            "2026.04.10",
            "--commit-sha",
            "abcdef1234567890",
            "--artifacts-dir",
            str(sample_release_root / "artifacts"),
            "--attestations-dir",
            str(sample_release_root / "attestations"),
            "--output-dir",
            str(out),
            "--fail-on",
            "not_ready",
        ],
    )
    assert result.exit_code == 0, result.output
    return out / "bundle.json"


# ---------------------------------------------------------------------------
# statement
# ---------------------------------------------------------------------------


@pytest.mark.integration
def test_statement_writes_intoto_statement(
    runner: CliRunner, sample_bundle: Path, tmp_path: Path
) -> None:
    target = tmp_path / "statement.intoto.json"
    result = runner.invoke(app, ["statement", str(sample_bundle), "--output", str(target)])
    assert result.exit_code == 0, result.output
    assert target.is_file()
    statement = json.loads(target.read_text(encoding="utf-8"))
    # in-toto Statement v1 carries _type, subject and predicateType.
    assert statement["_type"] == "https://in-toto.io/Statement/v1"
    assert "predicateType" in statement
    assert isinstance(statement["subject"], list) and statement["subject"]


@pytest.mark.integration
def test_statement_dsse_envelope_is_written_alongside(
    runner: CliRunner, sample_bundle: Path, tmp_path: Path
) -> None:
    target = tmp_path / "statement.intoto.json"
    result = runner.invoke(
        app,
        ["statement", str(sample_bundle), "--output", str(target), "--dsse-envelope"],
    )
    assert result.exit_code == 0, result.output
    envelope = target.with_suffix(".dsse.json")
    assert envelope.is_file()
    payload = json.loads(envelope.read_text(encoding="utf-8"))
    # A DSSE envelope has a base64 payload and a payloadType.
    assert "payload" in payload
    assert payload["payloadType"] == "application/vnd.in-toto+json"


@pytest.mark.integration
def test_a_failed_envelope_write_leaves_the_previous_pair_untouched(
    runner: CliRunner, sample_bundle: Path, tmp_path: Path
) -> None:
    """The statement and its envelope describe one bundle, or neither changes.

    They were written by two independent atomic writes, statement first. When
    the envelope could not be replaced (on Windows, another process holding it
    open is enough) the command exited 3 having already published the NEW
    statement beside the PREVIOUS bundle's envelope.
    """
    target = tmp_path / "st" / "statement.intoto.json"
    envelope = target.with_suffix(".dsse.json")
    args = ["statement", "--output", str(target), "--dsse-envelope"]
    first = runner.invoke(app, [args[0], str(sample_bundle), *args[1:]])
    assert first.exit_code == 0, first.output
    before = {path: path.read_text(encoding="utf-8") for path in (target, envelope)}

    raw = json.loads(sample_bundle.read_text(encoding="utf-8"))
    raw["bundle_id"] = "bundle-a-later-run"
    later = tmp_path / "later" / "bundle.json"
    later.parent.mkdir()
    later.write_text(json.dumps(raw), encoding="utf-8", newline="\n")

    real_replace = os.replace

    def _envelope_is_locked(src: Any, dst: Any, **kwargs: Any) -> None:
        if Path(str(dst)) == envelope and "~n" in Path(str(src)).name:
            raise PermissionError(13, "Permission denied")
        real_replace(src, dst, **kwargs)

    with mock.patch("os.replace", _envelope_is_locked):
        second = runner.invoke(app, [args[0], str(later), *args[1:]])

    assert second.exit_code != 0
    for path, content in before.items():
        assert path.read_text(encoding="utf-8") == content, f"{path.name} changed"
    assert sorted(p.name for p in target.parent.iterdir()) == sorted(
        [target.name, envelope.name]
    ), "scratch files were left behind"


@pytest.mark.integration
def test_statement_rejects_unknown_predicate_type(runner: CliRunner, sample_bundle: Path) -> None:
    result = runner.invoke(app, ["statement", str(sample_bundle), "--predicate-type", "bogus"])
    # 3, not 2, since 3.0.0: a rejected input is an input error, not a verdict.
    assert result.exit_code == 3
    assert "predicate-type" in result.output.lower() or "bogus" in result.output


_WRONG_TYPES = {
    "witness": "Witness does not define that type",
    "slsa-provenance": "has no buildDefinition or runDetails",
}


@pytest.mark.integration
@pytest.mark.parametrize("name", _WRONG_TYPES)
def test_a_type_that_does_not_fit_the_bundle_gives_a_warning(
    cli: Cli, sample_bundle: Path, tmp_path: Path, name: str
) -> None:
    output = tmp_path / "statement.json"
    arguments = ["statement", sample_bundle, "-o", output, "--predicate-type", name]

    code, out, err = cli(*arguments)
    assert code == 0
    assert f"--predicate-type {name} is deprecated" in err
    assert _WRONG_TYPES[name] in err
    assert "Use evidence-bundle (the default) or svr instead." in err
    assert err.endswith("A later major version may remove it.")
    assert "deprecated" not in out
    assert json.loads(output.read_bytes())["predicate"] == json.loads(sample_bundle.read_bytes())

    code, out, json_err = cli("--json-logs", *arguments)
    assert (code, json_err) == (0, "")
    assert json.loads(out)["warnings"] == [err]


@pytest.mark.integration
@pytest.mark.parametrize("name", ["evidence-bundle", "svr"])
def test_a_type_that_fits_gives_no_warning(
    cli: Cli, sample_bundle: Path, tmp_path: Path, name: str
) -> None:
    arguments = ["statement", sample_bundle, "-o", tmp_path / "s.json", "--predicate-type", name]

    code, _, err = cli(*arguments)
    assert (code, err) == (0, "")
    assert "warnings" not in json.loads(cli("--json-logs", *arguments)[1])


@pytest.mark.integration
def test_a_statement_that_was_not_written_gives_no_type_warning(
    cli: Cli, sample_bundle: Path
) -> None:
    onto_the_bundle = ["statement", sample_bundle, "-o", sample_bundle]

    code, _, err = cli(*onto_the_bundle, "--predicate-type", "witness")
    assert code == 3
    assert "deprecated" not in err


# ---------------------------------------------------------------------------
# vex
# ---------------------------------------------------------------------------


@pytest.mark.integration
def test_vex_writes_openvex_document(
    runner: CliRunner, sample_bundle: Path, tmp_path: Path
) -> None:
    target = tmp_path / "openvex.json"
    result = runner.invoke(app, ["vex", str(sample_bundle), "--output", str(target)])
    assert result.exit_code == 0, result.output
    assert target.is_file()
    document = json.loads(target.read_text(encoding="utf-8"))
    # OpenVEX documents carry an @context and a statements list.
    assert "@context" in document
    assert isinstance(document["statements"], list)


# ---------------------------------------------------------------------------
# guac
# ---------------------------------------------------------------------------


@pytest.mark.integration
def test_guac_writes_collection(runner: CliRunner, sample_bundle: Path, tmp_path: Path) -> None:
    target = tmp_path / "guac.json"
    result = runner.invoke(app, ["guac", str(sample_bundle), "-o", str(target)])
    assert result.exit_code == 0, result.output
    assert target.is_file()
    document = json.loads(target.read_text(encoding="utf-8"))
    assert "documents" in document
    assert isinstance(document["documents"], list)


@pytest.mark.integration
def test_guac_rejects_malformed_bundle(runner: CliRunner, tmp_path: Path) -> None:
    bad = tmp_path / "broken.json"
    bad.write_text("{ this is not valid json", encoding="utf-8")
    result = runner.invoke(app, ["guac", str(bad)])
    # Malformed JSON is a read/parse failure → exit code 3.
    #
    # This asserted 2 until 3.0.0, while tests/unit/test_verify_command.py
    # asserted 3 for the identical input on `verify`. The repo pinned both
    # contradictory contracts at once: five emitting commands returned 2 and
    # three returned 3 for the same class of failure, and `2` simultaneously
    # meant "release not_ready" and "Click usage error". A CI wrapper needed a
    # per-subcommand table to tell a bad file from a blocked release. 3 is now
    # the single input-error code (cli/_exit_codes.EXIT_INPUT_ERROR).
    assert result.exit_code == 3


# ---------------------------------------------------------------------------
# enrich
# ---------------------------------------------------------------------------


@pytest.mark.integration
def test_enrich_writes_enriched_bundle_without_feeds(
    runner: CliRunner, sample_bundle: Path, tmp_path: Path
) -> None:
    target = tmp_path / "enriched.json"
    # No --epss-feed / --kev-feed: enrichment runs with empty feeds and must
    # still produce a schema-valid bundle (KEV/EPSS columns simply absent).
    result = runner.invoke(app, ["enrich", str(sample_bundle), "--output", str(target)])
    assert result.exit_code == 0, result.output
    assert target.is_file()
    # The output must round-trip back into the bundle model unchanged in shape.
    enriched = EvidenceBundle.model_validate_json(target.read_text(encoding="utf-8"))
    assert enriched.summary is not None


# ---------------------------------------------------------------------------
# enrich — a requested feed that could not be used must fail loudly (SEC-01)
#
# The feed loaders degrade a missing or malformed file into an *empty* feed so
# library callers keep working. At the CLI that degradation is dangerous: an
# empty feed produces byte-for-byte the same bundle as passing no feed at all.
# A one-character typo in the path (`.csv` -> `.cvs`) therefore turned the
# exploitability check into a no-op while the bundle went on to claim "No
# exploitable CVEs detected under the EPSS / KEV thresholds" — with exit 0.
# Exit 3 for an unusable feed was already the documented contract in the
# module docstring; it had simply never been implemented.
# ---------------------------------------------------------------------------


@pytest.mark.integration
def test_enrich_exits_three_when_epss_feed_is_missing(
    runner: CliRunner, sample_bundle: Path, tmp_path: Path
) -> None:
    missing = tmp_path / "epss.cvs"  # the classic .csv typo
    result = runner.invoke(
        app,
        [
            "enrich",
            str(sample_bundle),
            "--output",
            str(tmp_path / "o.json"),
            "--epss-feed",
            str(missing),
        ],
    )
    assert result.exit_code == 3, result.output
    assert "epss.cvs" in result.output
    assert not (tmp_path / "o.json").exists()


@pytest.mark.integration
def test_enrich_exits_three_when_kev_feed_is_malformed(
    runner: CliRunner, sample_bundle: Path, tmp_path: Path
) -> None:
    broken = tmp_path / "kev.json"
    broken.write_text("{ not valid json", encoding="utf-8")
    result = runner.invoke(
        app,
        [
            "enrich",
            str(sample_bundle),
            "--output",
            str(tmp_path / "o.json"),
            "--kev-feed",
            str(broken),
        ],
    )
    assert result.exit_code == 3, result.output
    assert "no usable records" in result.output


@pytest.mark.integration
@pytest.mark.parametrize(
    ("flag", "name", "content", "label"),
    [
        ("--kev-feed", "kev.json", b"{ not valid json", "CISA KEV"),
        # A .gz that is not gzip: the EPSS loader's own degradation path.
        ("--epss-feed", "epss.csv.gz", b"not gzip at all", "EPSS"),
    ],
)
def test_enrich_unusable_feed_never_says_it_is_continuing(
    sample_bundle: Path, tmp_path: Path, flag: str, name: str, content: bytes, label: str
) -> None:
    """Enrichment fails closed, so no line may claim it carries on without the feed.

    The loader logged "continuing without KEV enrichment" on its way to an
    empty feed, and the CLI then exited 3 - two messages contradicting each
    other about whether the bundle was enriched. Run as a real process so the
    logging output on stderr is part of what is checked.
    """
    feed = tmp_path / name
    feed.write_bytes(content)
    target = tmp_path / "o.json"
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "evidence_collector.cli.main",
            "enrich",
            str(sample_bundle),
            "--output",
            str(target),
            flag,
            str(feed),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    output = result.stdout + result.stderr
    assert result.returncode == 3, output
    assert "continuing" not in output.lower()
    assert f"{label} feed" in output
    assert "nothing was written" in output
    assert not target.exists()


@pytest.mark.integration
def test_enrich_accepts_a_usable_feed(
    runner: CliRunner, sample_bundle: Path, tmp_path: Path
) -> None:
    """The guard must not reject a real feed — the positive control."""
    epss = tmp_path / "epss.csv"
    epss.write_text(
        "#model_version:v2026.06.15,score_date:2026-08-01T00:00:00+0000\n"
        "cve,epss,percentile\n"
        "CVE-2024-12345,0.97132,0.99991\n",
        encoding="utf-8",
    )
    target = tmp_path / "enriched.json"
    result = runner.invoke(
        app,
        ["enrich", str(sample_bundle), "--output", str(target), "--epss-feed", str(epss)],
    )
    assert result.exit_code == 0, result.output
    assert target.is_file()


@pytest.mark.integration
@pytest.mark.parametrize(("flag", "label"), [("--epss-feed", "EPSS"), ("--kev-feed", "KEV")])
def test_enrich_names_a_directory_passed_as_a_feed(
    sample_bundle: Path, tmp_path: Path, flag: str, label: str
) -> None:
    """A directory is not a missing file: say what it is so the fix is obvious."""
    feed_dir = tmp_path / "feeds"
    feed_dir.mkdir()
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "evidence_collector.cli.main",
            "enrich",
            str(sample_bundle),
            "--output",
            str(tmp_path / "o.json"),
            flag,
            str(feed_dir),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    output = result.stdout + result.stderr
    assert result.returncode == 3, output
    assert f"{label} feed" in output
    assert "is a directory, not a file" in output
    assert "file not found" not in output
