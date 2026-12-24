"""OSV / OSV-Scanner native JSON parser.

OSV (https://ossf.github.io/osv-schema/) is the lingua franca OSS
vulnerability format used by GHSA, PyPA, RustSec, Cargo, and others.
OSV-Scanner (https://google.github.io/osv-scanner/) wraps the schema
in a top-level ``results[*]`` envelope keyed by source (lockfile,
sbom, container).

This parser handles both shapes:

* **OSV-Scanner output** — a JSON object with a ``results`` array,
  where each result has ``packages[*].vulnerabilities[*]`` (one OSV
  record per vulnerability) plus ``packages[*].groups[*]``, which clusters
  aliased records (a GHSA and a Go advisory for the same issue, say). Each
  group counts as one finding, at the most severe bucket among its rated
  members, else its ``max_severity``; a record in no group counts alone.
* **Single OSV record** — a flat OSV vulnerability document with ``id``
  and ``affected[*]`` at the top level. Common when GHSA or PyPA
  records are saved directly as evidence.

The parser stays minimal: it counts findings by severity bucket,
extracts CVE aliases for the EPSS/KEV enrichment lane, and lists the
distinct ecosystems touched. Tool identification is done by the
``ParsedOsv.tool_name`` field which defaults to ``osv-scanner`` for
the wrapped shape and ``osv`` for the single-record shape.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from evidence_collector.parsers._common import (
    ParsedArtifact,
    ParseError,
    read_json_artifact,
)
from evidence_collector.parsers._cvss4 import score_cvss4

_CVE_PATTERN = re.compile(r"\bCVE-(?:19|20)\d{2}-\d{4,7}\b", re.IGNORECASE)


@dataclass
class ParsedOsv:
    artifact: ParsedArtifact
    tool_name: str
    tool_version: str | None = None
    findings_count: dict[str, int] = field(default_factory=dict)
    total_findings: int = 0
    cve_ids: list[str] = field(default_factory=list)
    ecosystems: list[str] = field(default_factory=list)
    package_count: int = 0
    raw: dict[str, Any] = field(default_factory=dict)


def _empty_findings() -> dict[str, int]:
    return {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}


def _severity_bucket_from_cvss(score: float) -> str:
    """Map a CVSS base score to one of the canonical buckets.

    The thresholds match CVSS v3.1 qualitative severity ratings
    (https://www.first.org/cvss/v3.1/specification-document §5).
    """
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"


# CVSS v3.1 base metric weights (FIRST specification, section 7.4).
_CVSS3_WEIGHTS: dict[str, dict[str, float]] = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_CVSS3_PR: dict[str, dict[str, float]] = {
    "U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "C": {"N": 0.85, "L": 0.68, "H": 0.5},
}
_QUALITATIVE_BUCKETS: dict[str, str] = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MODERATE": "medium",
    "MEDIUM": "medium",
    "LOW": "low",
}


def _cvss3_roundup(value: float) -> float:
    """The specification's Roundup, done in integers to avoid float drift."""
    scaled = round(value * 100_000)
    if scaled % 10_000 == 0:
        return scaled / 100_000.0
    return (scaled // 10_000 + 1) / 10.0


def _cvss3_base_score(vector: str) -> float | None:
    """Compute the base score of a CVSS v3.0 or v3.1 vector.

    Both versions share the base equations. Only the eight base metrics are
    read; temporal and environmental metrics do not change the base score. A
    vector missing any base metric, or carrying a value the specification
    does not define, returns ``None`` rather than a guess.
    """
    head, _, body = vector.partition("/")
    if head not in {"CVSS:3.0", "CVSS:3.1"}:
        return None
    metrics = dict(part.split(":", 1) for part in body.split("/") if ":" in part)
    try:
        scope = metrics["S"]
        weights = {name: table[metrics[name]] for name, table in _CVSS3_WEIGHTS.items()}
        privileges = _CVSS3_PR[scope][metrics["PR"]]
    except KeyError:
        return None
    impact_sub = 1 - (1 - weights["C"]) * (1 - weights["I"]) * (1 - weights["A"])
    if scope == "U":
        impact = 6.42 * impact_sub
    else:
        impact = 7.52 * (impact_sub - 0.029) - 3.25 * (impact_sub - 0.02) ** 15
    exploitability = 8.22 * weights["AV"] * weights["AC"] * privileges * weights["UI"]
    if impact <= 0:
        return 0.0
    if scope == "U":
        return _cvss3_roundup(min(impact + exploitability, 10.0))
    return _cvss3_roundup(min(1.08 * (impact + exploitability), 10.0))


def _extract_cvss_score(severity_entry: Any) -> float | None:
    """Pull a numeric CVSS base score from an OSV ``severity[*]`` entry.

    OSV severity entries are ``{"type": "CVSS_V3" | "CVSS_V4", "score":
    "CVSS:3.1/AV:N/AC:L/..."}``. A v3.0 or v3.1 vector is scored with the
    specification's base equations. A bare number (``"7.5"``) is still
    accepted when finite and between 0 and 10. CVSS 4.0 uses the pinned FIRST
    reference tables and interpolation, including supplied Threat and
    Environmental metrics. Invalid vectors still use the advisory fallback.
    """
    if not isinstance(severity_entry, dict):
        return None
    score_raw = severity_entry.get("score")
    if not isinstance(score_raw, str):
        return None
    score_raw = score_raw.strip()
    # Plain numeric score, e.g. "7.5".
    try:
        numeric = float(score_raw)
        return numeric if math.isfinite(numeric) and 0 <= numeric <= 10 else None
    except ValueError:
        pass
    if score_raw.startswith("CVSS:3."):
        return _cvss3_base_score(score_raw)
    if score_raw.startswith("CVSS:4.0/"):
        return score_cvss4(score_raw)
    return None


def _bucket_for_vulnerability(vuln: dict[str, Any]) -> str:
    """Return the severity bucket for a single OSV vulnerability.

    Picks the highest CVSS score across the ``severity[*]`` entries
    that we can parse. Without one, the advisory's own qualitative rating
    (``database_specific.severity``, which GitHub advisories carry) is used,
    and only then ``medium``, so an unrated finding still flows into the
    verdict.
    """
    severities = vuln.get("severity")
    best: float | None = None
    for entry in severities if isinstance(severities, list) else []:
        score = _extract_cvss_score(entry)
        if score is None:
            continue
        if best is None or score > best:
            best = score
    if best is not None:
        return _severity_bucket_from_cvss(best)
    specific = vuln.get("database_specific")
    rating = specific.get("severity") if isinstance(specific, dict) else None
    if isinstance(rating, str) and rating.strip().upper() in _QUALITATIVE_BUCKETS:
        return _QUALITATIVE_BUCKETS[rating.strip().upper()]
    return "medium"


def _is_rated(vuln: dict[str, Any]) -> bool:
    """Whether a record carries a severity of its own (not the medium fallback)."""
    severities = vuln.get("severity")
    if isinstance(severities, list) and any(_extract_cvss_score(e) is not None for e in severities):
        return True
    specific = vuln.get("database_specific")
    rating = specific.get("severity") if isinstance(specific, dict) else None
    return isinstance(rating, str) and rating.strip().upper() in _QUALITATIVE_BUCKETS


_BUCKET_ORDER = ("info", "low", "medium", "high", "critical")


def _package_buckets(entry: dict[str, Any], vulns: list[dict[str, Any]]) -> list[str]:
    """One bucket per finding in a package, folding alias groups into one.

    Only string ids take part in the grouping. A record whose id is anything
    else counts alone, as it does when the package has no groups.
    """
    groups = entry.get("groups")
    by_id = {v["id"]: v for v in vulns if isinstance(v.get("id"), str)}
    grouped: set[str] = set()
    buckets: list[str] = []
    for group in groups if isinstance(groups, list) else []:
        ids = group.get("ids") if isinstance(group, dict) else None
        candidates = ids if isinstance(ids, list) else []
        members = [by_id[i] for i in candidates if isinstance(i, str) and i in by_id]
        if not members:
            continue
        grouped.update(str(m["id"]) for m in members)
        rated = [_bucket_for_vulnerability(m) for m in members if _is_rated(m)]
        if rated:
            buckets.append(max(rated, key=_BUCKET_ORDER.index))
            continue
        score = _extract_cvss_score({"score": group.get("max_severity")})
        buckets.append("medium" if score is None else _severity_bucket_from_cvss(score))
    for vuln in vulns:
        vuln_id = vuln.get("id")
        if not isinstance(vuln_id, str) or vuln_id not in grouped:
            buckets.append(_bucket_for_vulnerability(vuln))
    return buckets


def _collect_cves_from_strings(values: Any, sink: set[str]) -> None:
    if not isinstance(values, list):
        return
    for value in values:
        if not isinstance(value, str):
            continue
        for match in _CVE_PATTERN.findall(value):
            sink.add(match.upper())


def _is_osv_scanner_envelope(data: dict[str, Any]) -> bool:
    """True for a report of OSV-Scanner, and not for another tool with a ``results`` list.

    Bandit, Semgrep and tfsec have one too. OSV-Scanner writes ``packages`` in every
    result. Its clean report is ``{"results": []}``, and since 1.5 also has
    ``experimental_config``.
    """
    results = data.get("results")
    if not isinstance(results, list):
        return False
    if not results:
        return len(data) == 1 or "experimental_config" in data
    return any(isinstance(result, dict) and "packages" in result for result in results)


def _is_single_osv_record(data: dict[str, Any]) -> bool:
    return isinstance(data.get("id"), str) and isinstance(data.get("affected"), list)


def looks_like_osv(data: Any) -> bool:
    """True for a report of OSV-Scanner or a single OSV record, given its parsed JSON."""
    return isinstance(data, dict) and (
        _is_osv_scanner_envelope(data) or _is_single_osv_record(data)
    )


def _parse_osv_scanner_envelope(
    data: dict[str, Any],
) -> tuple[dict[str, int], int, list[str], list[str], int]:
    findings: dict[str, int] = _empty_findings()
    total = 0
    cve_ids: set[str] = set()
    ecosystems: list[str] = []
    seen_ecosystems: set[str] = set()
    package_count = 0

    for result in data["results"]:
        if not isinstance(result, dict):
            continue
        packages = result.get("packages")
        if not isinstance(packages, list):
            continue
        for entry in packages:
            if not isinstance(entry, dict):
                continue
            package = entry.get("package")
            if isinstance(package, dict):
                eco = package.get("ecosystem")
                if isinstance(eco, str) and eco and eco not in seen_ecosystems:
                    ecosystems.append(eco)
                    seen_ecosystems.add(eco)
            vulns = entry.get("vulnerabilities")
            if not isinstance(vulns, list):
                continue
            if vulns:
                package_count += 1
            records = [vuln for vuln in vulns if isinstance(vuln, dict)]
            for bucket in _package_buckets(entry, records):
                total += 1
                findings[bucket] += 1
            for vuln in records:
                _collect_cves_from_strings(vuln.get("aliases"), cve_ids)
                _collect_cves_from_strings([vuln.get("id")], cve_ids)
    return findings, total, sorted(cve_ids), ecosystems, package_count


def _parse_single_osv_record(
    data: dict[str, Any],
) -> tuple[dict[str, int], int, list[str], list[str], int]:
    findings: dict[str, int] = _empty_findings()
    bucket = _bucket_for_vulnerability(data)
    findings[bucket] += 1
    cve_ids: set[str] = set()
    _collect_cves_from_strings(data.get("aliases"), cve_ids)
    _collect_cves_from_strings([data.get("id")], cve_ids)
    ecosystems: list[str] = []
    seen_ecosystems: set[str] = set()
    affected = data.get("affected")
    if isinstance(affected, list):
        for entry in affected:
            if not isinstance(entry, dict):
                continue
            package = entry.get("package")
            if not isinstance(package, dict):
                continue
            eco = package.get("ecosystem")
            if isinstance(eco, str) and eco and eco not in seen_ecosystems:
                ecosystems.append(eco)
                seen_ecosystems.add(eco)
    return findings, 1, sorted(cve_ids), ecosystems, 1 if affected else 0


def parse_osv(path: str | Path) -> ParsedOsv:
    artifact, data = read_json_artifact(path)

    if _is_osv_scanner_envelope(data):
        findings, total, cve_ids, ecosystems, package_count = _parse_osv_scanner_envelope(data)
        tool_name = "osv-scanner"
    elif _is_single_osv_record(data):
        findings, total, cve_ids, ecosystems, package_count = _parse_single_osv_record(data)
        tool_name = "osv"
    else:
        raise ParseError(
            f"File {artifact.path} is neither an OSV-Scanner envelope (results[]) "
            "nor a single OSV record (id + affected[])."
        )

    return ParsedOsv(
        artifact=artifact,
        tool_name=tool_name,
        findings_count=findings,
        total_findings=total,
        cve_ids=cve_ids,
        ecosystems=ecosystems,
        package_count=package_count,
        raw=data,
    )
