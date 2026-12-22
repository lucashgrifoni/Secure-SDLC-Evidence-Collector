"""EPSS (Exploit Prediction Scoring System) feed loader.

The EPSS feed is published daily by FIRST.org as a gzipped CSV at
``https://epss.cyentia.com/epss_scores-current.csv.gz``. The header
comment line contains the model version and the score date, e.g.::

    #model_version:v2026.01.04,score_date:2026-05-17T00:00:00+0000
    cve,epss,percentile
    CVE-2023-1234,0.97132,0.99991
    ...

This module accepts either the gzipped CSV (auto-detected by file suffix) or a
plain ``.csv``. The loader is deterministic and never touches the network: the
operator downloads the feed and passes it with ``enrich --epss-feed``. Nothing
in this package refreshes it for them, despite what an earlier version of this
docstring said.
"""

from __future__ import annotations

import csv
import io
import itertools
import logging
import math
import re
from dataclasses import dataclass, field
from pathlib import Path

from evidence_collector.intelligence._feeds import MALFORMED_FEED, read_feed

logger = logging.getLogger(__name__)

# The feed of 2026-12-22 is 13 MB once decompressed, with 432,111 CVEs.
_MAX_MB = 50

_HEADER_DATE_PATTERN = re.compile(r"score_date:([0-9]{4}-[0-9]{2}-[0-9]{2})")
_HEADER_MODEL_PATTERN = re.compile(r"model_version:(v?[0-9][\w.\-]*)")


@dataclass(frozen=True)
class EpssRecord:
    """A single CVE entry in the EPSS feed."""

    cve_id: str
    epss_score: float
    epss_percentile: float


@dataclass
class EpssFeed:
    """Loaded EPSS feed with O(1) CVE lookup."""

    feed_date: str | None
    model_version: str | None = None
    records: dict[str, EpssRecord] = field(default_factory=dict)

    def get(self, cve_id: str) -> EpssRecord | None:
        return self.records.get(cve_id.upper())


def _parse_float(value: str) -> float | None:
    try:
        result = float(value)
    except (TypeError, ValueError):
        return None
    if math.isnan(result):
        return None
    if result < 0.0 or result > 1.0:
        return None
    return result


def load_epss_feed(path: Path) -> EpssFeed:
    """Load an EPSS feed from ``path``.

    Returns an empty :class:`EpssFeed` if the file is missing, malformed,
    or contains no parseable rows. Callers treat an empty feed as
    "enrichment unavailable" so a stale or absent feed degrades into the
    pre-enrichment baseline rather than failing the pipeline.
    """
    if not path.is_file():
        return EpssFeed(feed_date=None, records={})
    try:
        return _read_epss(path)
    except MALFORMED_FEED as exc:
        # Say only what happened. Whether the caller carries on is its call:
        # `enrich` stops with exit 3 on an unusable feed, so "continuing
        # without enrichment" here contradicted the command's own error.
        logger.warning("Could not read the EPSS feed at %s: %s: %s", path, type(exc).__name__, exc)
        return EpssFeed(feed_date=None, records={})


def _read_epss(path: Path) -> EpssFeed:
    """Parse ``path``, raising on anything :data:`MALFORMED_FEED` names."""
    content = read_feed(path, _MAX_MB)
    # The published .gz is UTF-8. In a plain CSV, which people cut and edit, a
    # bad byte costs only the row it is in.
    errors = "strict" if path.suffix == ".gz" else "replace"
    lines = io.TextIOWrapper(io.BytesIO(content), encoding="utf-8-sig", errors=errors, newline="")

    feed = EpssFeed(feed_date=None)
    header = lines.readline()
    comment_lines = 0
    if header.startswith("#"):
        if match := _HEADER_DATE_PATTERN.search(header):
            feed.feed_date = match.group(1)
        if match := _HEADER_MODEL_PATTERN.search(header):
            feed.model_version = match.group(1)
        header = lines.readline()
        comment_lines = 1

    reader = csv.DictReader(itertools.chain([header], lines))
    unreadable: list[int] = []
    readable = 0
    for row in reader:
        cve_id = (row.get("cve") or row.get("cveID") or "").strip().upper()
        if not cve_id.startswith("CVE-"):
            continue
        score = _parse_float(row.get("epss", ""))
        percentile = _parse_float(row.get("percentile", ""))
        if score is None or percentile is None:
            unreadable.append(comment_lines + reader.line_num)
            continue
        readable += 1
        feed.records[cve_id] = EpssRecord(
            cve_id=cve_id,
            epss_score=score,
            epss_percentile=percentile,
        )

    # A CVE that is missing from the feed looks like one EPSS does not score.
    if unreadable:
        logger.warning(
            "EPSS feed %s: %d of %d CVE rows could not be read, the first on line %d. "
            "Those CVEs count as having no EPSS score.",
            path,
            len(unreadable),
            len(unreadable) + readable,
            unreadable[0],
        )
    if not content.endswith((b"\n", b"\r")):
        logger.warning("EPSS feed %s does not end with a newline, so it may be cut short.", path)
    return feed
