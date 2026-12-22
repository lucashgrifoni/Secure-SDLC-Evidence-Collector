"""What `enrich` says about a feed that is cut, damaged or far larger than a real one.

A CVE that is missing from the feed looks like one that EPSS does not score. So
the loader says when a feed is damaged, and the command says which CVEs of the
bundle the feed has nothing on.
"""

from __future__ import annotations

import gzip
import json
import logging
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from evidence_collector.cli.main import app
from evidence_collector.controls import catalog_with_provenance, load_catalog
from evidence_collector.intelligence import EpssFeed, load_epss_feed, load_kev_feed
from evidence_collector.parsers._common import ParseError

_HEADER = (
    "#model_version:v2026.06.15,score_date:2026-12-22T12:00:22Z\n"  # as published on that day
    "cve,epss,percentile\n"
)
_COMPLETE = _HEADER + "CVE-1999-0001,0.04753,0.92332\nCVE-2024-12345,0.97132,0.99991\n"
_MB = 1024 * 1024


def _load(tmp_path: Path, content: str | bytes, suffix: str = ".csv") -> EpssFeed:
    raw = content.encode("utf-8") if isinstance(content, str) else content
    path = tmp_path / f"epss{suffix}"
    path.write_bytes(gzip.compress(raw) if suffix == ".csv.gz" else raw)
    return load_epss_feed(path)


def _warnings(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]


@pytest.mark.parametrize("suffix", [".csv", ".csv.gz"])
@pytest.mark.parametrize(
    "content",
    [
        pytest.param(_COMPLETE, id="as published"),
        pytest.param(_COMPLETE.replace("\n", "\r\n"), id="crlf"),
        pytest.param("\ufeff" + _COMPLETE, id="byte order mark"),
        pytest.param(_COMPLETE.split("\n", 1)[1], id="no comment line"),
        pytest.param(_COMPLETE + "\n\n", id="blank lines at the end"),
    ],
)
def test_a_complete_feed_is_read_without_a_warning(
    content: str, suffix: str, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    feed = _load(tmp_path, content, suffix)

    assert sorted(feed.records) == ["CVE-1999-0001", "CVE-2024-12345"]
    assert _warnings(caplog) == []


@pytest.mark.parametrize(
    ("end", "kept", "unreadable"),
    [
        ("CVE-2024-12", 1, True),
        ("CVE-2024-12345,0.9", 1, True),
        # The cut is inside the last number: the row is readable, and wrong.
        ("CVE-2024-12345,0.97132,0.9", 2, False),
        ("CV", 1, False),
    ],
)
def test_a_feed_cut_in_the_middle_of_a_line_is_pointed_out(
    end: str, kept: int, unreadable: bool, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    feed = _load(tmp_path, _COMPLETE.split("CVE-2024-12345")[0] + end)

    assert len(feed.records) == kept
    warnings = _warnings(caplog)
    assert any("does not end with a newline, so it may be cut short" in w for w in warnings)
    assert any("1 of 2 CVE rows could not be read" in w for w in warnings) is unreadable


@pytest.mark.parametrize("suffix", [".csv", ".csv.gz"])
def test_damaged_rows_are_counted_and_the_first_one_is_located(
    suffix: str, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    content = (
        _HEADER
        + "CVE-2024-0001,0.1,0.5\n"
        + "CVE-2024-0002,n/a,0.5\n"
        + "CVE-2024-0003,0.5,1.7\n"
        + "CVE-2024-0004,,\n"
        + "CVE-2024-0005,0.2,0.6\n"
    )

    feed = _load(tmp_path, content, suffix)

    assert sorted(feed.records) == ["CVE-2024-0001", "CVE-2024-0005"]
    (warning,) = _warnings(caplog)
    assert "3 of 5 CVE rows could not be read, the first on line 4" in warning


def test_rows_that_are_not_cves_are_no_damage(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """A hand-made extract can hold notes and other identifiers."""
    feed = _load(tmp_path, _COMPLETE + "GHSA-xxxx-yyyy-zzzz,,\n# reviewed on Monday,,\n")

    assert len(feed.records) == 2
    assert _warnings(caplog) == []


def test_a_small_gzip_that_expands_past_the_limit_is_refused(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    path = tmp_path / "epss.csv.gz"
    row = b"CVE-2024-12345,0.97132,0.99991\n"
    block = row * (_MB // len(row))
    with gzip.open(path, "wb", compresslevel=1) as stream:
        stream.write(_HEADER.encode())
        for _ in range(52):
            stream.write(block)
    assert path.stat().st_size < _MB

    assert load_epss_feed(path).records == {}

    assert any("it holds more than 50 MB" in w for w in _warnings(caplog))


def _kev(padding: int = 0) -> str:
    return json.dumps(
        {
            "catalogVersion": "2026.12.18",
            "dateReleased": "2026-12-18T19:46:51.5617Z",
            "vulnerabilities": [{"cveID": "CVE-2024-12345", "notes": " " * padding}],
        }
    )


def test_a_kev_file_past_the_limit_is_refused(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    path = tmp_path / "kev.json"
    path.write_text(_kev(24 * _MB), encoding="utf-8")
    assert load_kev_feed(path).contains("CVE-2024-12345")
    assert _warnings(caplog) == []

    path.write_text(_kev(25 * _MB), encoding="utf-8")
    assert load_kev_feed(path).records == {}
    assert any("it holds more than 25 MB" in w for w in _warnings(caplog))


def test_a_feed_that_does_not_fit_in_memory_is_unusable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def no_memory(*args: Any, **kwargs: Any) -> Any:
        raise MemoryError

    path = tmp_path / "kev.json"
    path.write_text(_kev(), encoding="utf-8")
    monkeypatch.setattr("evidence_collector.intelligence.kev.json.loads", no_memory)

    assert load_kev_feed(path).records == {}
    assert any("MemoryError" in w for w in _warnings(caplog))


# ---------------------------------------------------------------------------
# What the command reports
# ---------------------------------------------------------------------------


def _bundle(tmp_path: Path, sample_release_root: Path, *cve_lists: list[str]) -> Path:
    """The sample bundle with one dependency scan per list of identifiers."""
    out = tmp_path / "out"
    result = CliRunner().invoke(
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
        ],
    )
    assert result.exit_code == 0, result.output
    path = out / "bundle.json"
    bundle = json.loads(path.read_text(encoding="utf-8"))
    scan = next(e for e in bundle["evidence"] if e["cve_ids"])
    others = [e for e in bundle["evidence"] if not e["cve_ids"]]
    # The first one keeps its id, which the control results refer to.
    scans = [
        {**scan, "evidence_id": scan["evidence_id"] + "x" * n, "cve_ids": cves}
        for n, cves in enumerate(cve_lists)
    ]
    path.write_text(json.dumps({**bundle, "evidence": others + scans}), encoding="utf-8")
    return path


def _feeds(tmp_path: Path) -> tuple[list[str], list[str]]:
    epss = tmp_path / "epss.csv"
    epss.write_text(_COMPLETE, encoding="utf-8")
    catalog = tmp_path / "kev.json"
    catalog.write_text(_kev(), encoding="utf-8")
    return ["--epss-feed", str(epss)], ["--kev-feed", str(catalog)]


def _enrich(bundle: Path, *args: str, json_logs: bool = False) -> Any:
    options = ["--json-logs"] if json_logs else []
    runner = CliRunner(env={"COLUMNS": "300"})
    result = runner.invoke(app, [*options, "enrich", str(bundle), *args])
    assert result.exit_code == 0, result.output
    if not json_logs:
        return result.stdout
    events = [json.loads(line) for line in result.stdout.splitlines()]
    return next(e for e in events if e["event"] == "enrich_completed")


def test_enrich_names_the_cves_that_have_no_epss_score(
    tmp_path: Path, sample_release_root: Path
) -> None:
    bundle = _bundle(
        tmp_path, sample_release_root, ["CVE-2024-12345", "CVE-2026-0001"], ["cve-2026-0001"]
    )
    epss, _ = _feeds(tmp_path)

    assert "No EPSS score for 1 of 2 CVEs: CVE-2026-0001" in _enrich(bundle, *epss)
    assert _enrich(bundle, *epss, json_logs=True)["cves_without_epss"] == 1


def test_a_long_list_of_unscored_cves_is_cut(tmp_path: Path, sample_release_root: Path) -> None:
    bundle = _bundle(tmp_path, sample_release_root, [f"CVE-2026-{n:04d}" for n in range(1, 13)])
    epss, _ = _feeds(tmp_path)

    output = _enrich(bundle, *epss)

    assert "No EPSS score for 12 of 12 CVEs: CVE-2026-0001, " in output
    assert "CVE-2026-0005 and 7 more" in output
    assert "CVE-2026-0006" not in output


def test_text_that_only_starts_like_a_cve_id_never_reaches_the_console(
    tmp_path: Path, sample_release_root: Path
) -> None:
    """A scanner report can hold any text as an id.

    A line break in one would let a report give commands to the CI log
    (`::add-mask::`), and an escape sequence would let it rewrite the terminal.
    """
    ids = ["CVE-2026-0001", "CVE-2026-0002\n::add-mask::x", "CVE-2026-0003\x1b[2J"]
    bundle = _bundle(tmp_path, sample_release_root, ids)
    epss, _ = _feeds(tmp_path)

    output = _enrich(bundle, *epss)

    assert "No EPSS score for 1 of 1 CVEs: CVE-2026-0001\n" in output
    assert "::add-mask::" not in output
    assert "\x1b" not in output


def test_nothing_is_said_about_epss_when_every_cve_has_a_score_or_no_feed_was_given(
    tmp_path: Path, sample_release_root: Path
) -> None:
    bundle = _bundle(tmp_path, sample_release_root, ["CVE-2024-12345"])
    epss, catalog = _feeds(tmp_path)

    assert "No EPSS score" not in _enrich(bundle, *epss, *catalog)
    assert _enrich(bundle, *epss, json_logs=True)["cves_without_epss"] == 0
    assert "No EPSS score" not in _enrich(bundle, *catalog)
    assert _enrich(bundle, *catalog, json_logs=True)["cves_without_epss"] is None


def test_a_cve_reported_by_several_scanners_counts_once_in_kev(
    tmp_path: Path, sample_release_root: Path
) -> None:
    bundle = _bundle(
        tmp_path,
        sample_release_root,
        ["CVE-2024-12345"],
        ["CVE-2024-12345", "CVE-1999-0001"],
        ["cve-2024-12345", "GHSA-xxxx-yyyy-zzzz"],
    )
    _, catalog = _feeds(tmp_path)

    event = _enrich(bundle, *catalog, json_logs=True)

    assert (event["cves_in_kev"], event["distinct_cves"]) == (1, 2)
    assert "cves=2 kev=1 " in _enrich(bundle, *catalog)


def test_a_bundle_that_only_kept_kev_counts_never_reports_more_than_it_knows(
    tmp_path: Path, sample_release_root: Path
) -> None:
    """Bundles enriched before `kev_cve_ids` existed say how many, not which ones."""
    cves = ["CVE-2024-12345", "CVE-1999-0001"]
    bundle = _bundle(tmp_path, sample_release_root, cves, cves)
    epss, catalog = _feeds(tmp_path)
    _enrich(bundle, *catalog)
    data = json.loads(bundle.read_text(encoding="utf-8"))
    for evidence in data["evidence"]:
        if intel := evidence["vulnerability_intelligence"]:
            intel["cves_in_kev_count"] = 2
            intel["kev_cve_ids"] = []
    bundle.write_text(json.dumps(data), encoding="utf-8")

    event = _enrich(bundle, *epss, json_logs=True)

    assert (event["cves_in_kev"], event["distinct_cves"]) == (2, 2)


@pytest.mark.parametrize("load", [load_catalog, catalog_with_provenance])
def test_a_catalog_past_the_input_limit_is_refused(load: Any, tmp_path: Path) -> None:
    """The limit every evidence file has. The commands end with exit 3, as for any bad catalog."""
    catalog = tmp_path / "catalog.yaml"
    catalog.write_bytes(b"# padding\n" * (26 * _MB // 10))

    with pytest.raises(ParseError, match="safety cap"):
        load(catalog)
