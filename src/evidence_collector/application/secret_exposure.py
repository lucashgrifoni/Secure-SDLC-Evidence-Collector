"""Say which raw files can quote a secret, so that a copy of the evidence can leave them out."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Sequence
from functools import lru_cache
from pathlib import Path
from typing import Any

from evidence_collector.domain.enums import EvidenceStatus, EvidenceType
from evidence_collector.domain.models import NormalizedEvidence
from evidence_collector.normalizers.engine import is_known_scanner
from evidence_collector.parsers import garak, gitlab_security, junit, sarif, trivy_json
from evidence_collector.parsers._common import ParseError, json_object
from evidence_collector.parsers.osv import looks_like_osv

_SCAN = "it is the report of a secret scan that is not clean, so it can quote a secret"
_UNKNOWN_SCANNER = "an unknown scanner wrote it and it has results, so it can quote a secret"
_UNKNOWN_ATTESTATION = (
    "it is an attestation of a type that pack does not know, so it can quote a secret"
)
_READ_IN_PART = "the collector could not read all of it, so it can quote a secret"
_RULE = "a rule about secrets found something, so it can quote a secret"
_FAILED_CASE = "a test case about secrets failed, so it can quote a secret"

# AWS-0122 is the check of Trivy for secrets in user data. Its title is about encryption.
_SECRET = re.compile(
    r"secret|credential|password|\bcwe-(?:259|321|798)\b"
    r"|(?:hard.?coded?|encoded|detected).{0,60}(?:key|token|value)|token.{0,60}exposed"
    r"|key.{0,60}plain.?text|(?:no|contains?|with|defines).sensitive|aws-0122",
    re.IGNORECASE,
)
# The title of an advisory speaks of the credentials that a package leaks, not of one
# in the code: "Insufficiently Protected Credentials in Requests" is CVE-2018-18074.
# Snyk calls it SNYK-PYTHON-REQUESTS-72435. SNYK-CC-K8S-1 is a rule about configuration
# files, and snyk-api-token is one of Gitleaks.
_ADVISORY = re.compile(r"(?:cve|ghsa|pysec|gms)-|snyk-(?!cc-)\w+-\w+-\d", re.IGNORECASE)

# How the predicate type of an attestation starts when it is not made for the report of a
# scan or the output of a command. One of any other type can have them, in any format.
_KNOWN_ATTESTATIONS = (
    "https://slsa.dev/provenance/",
    "https://slsa.dev/verification_summary/",
    "https://in-toto.io/attestation/release/",
    "https://in-toto.io/attestation/svr/",
    "https://in-toto.io/attestation/test-result/",
    "https://in-toto.io/attestation/vulns/",
    "https://spdx.dev/Document",
    "https://cyclonedx.org/bom",
    "https://openvex.dev/ns",
    "https://docs.pypi.org/attestations/publish/",
    "https://github.com/npm/attestation/tree/main/specs/publish/",
)


def reason_to_leave_out(
    records: Sequence[NormalizedEvidence],
    content: bytes,
    path: Path,
    *,
    read_in_part: bool = False,
) -> str | None:
    """Why the raw file of ``records`` can quote a secret, or None when nothing says so.

    ``content`` is what the file at ``path`` holds, and ``read_in_part`` says that the
    collector could not read some of it.
    """
    for record in records:
        if reason := _reason_of(record):
            return reason
        if record.source.name == "garak" and not garak.is_garak_report(content, path):
            return _UNKNOWN_SCANNER
    if read_in_part:
        return _READ_IN_PART
    try:
        return _reason_of_report(json_object(content, path))
    except ParseError:
        return _FAILED_CASE if _has_failed_case_about_secrets(content, path) else None


def _reason_of(record: NormalizedEvidence) -> str | None:
    # A result that somebody accepted is not an open finding, and the report quotes it too.
    has_results = any(record.findings_count.values()) or "suppressed_count" in record.metadata
    if record.evidence_type is EvidenceType.SECRETS_SCAN and not record.manual:
        is_clean = record.status is EvidenceStatus.PASSED and not has_results
        return None if is_clean else _SCAN
    if has_results and record.classification and record.classification.reason == "fallback_sast":
        return _UNKNOWN_SCANNER
    return _UNKNOWN_ATTESTATION if _is_an_unknown_attestation(record) else None


def _is_an_unknown_attestation(record: NormalizedEvidence) -> bool:
    """Whether the file has an attestation of another type.

    The record says it. To find the types again here would take every envelope and encoding
    that the collector reads.
    """
    named = record.metadata.get("predicate_types", record.metadata.get("predicate_type"))
    types = named if isinstance(named, list) else [named]
    return named is not None and not all(str(t).startswith(_KNOWN_ATTESTATIONS) for t in types)


def _is_from_an_unknown_scanner(report: dict[str, Any]) -> bool:
    """Whether a report has results of a scanner that no list of the normalizer has.

    Up to 4.3.6 any JSON with a list called ``results`` was recorded as OSV-Scanner's.
    """
    other_scanner = gitlab_security.scanner_outside_gitlab(report)
    if other_scanner is not None:
        return not is_known_scanner(other_scanner)
    results = report.get("results")
    return isinstance(results, list) and bool(results) and not looks_like_osv(report)


def _reason_of_report(report: dict[str, Any]) -> str | None:
    if _is_from_an_unknown_scanner(report):
        return _UNKNOWN_SCANNER
    return _RULE if _has_one_about_secrets(_finding_rules(report)) else None


def _has_failed_case_about_secrets(content: bytes, path: Path) -> bool:
    """Whether a JUnit report has one. A file that is not XML has none."""
    try:
        return _has_one_about_secrets(junit.finding_rules(content, path))
    except ParseError:
        return False


def _finding_rules(report: dict[str, Any]) -> Iterator[tuple[list[Any], list[Any]]]:
    """The ids of each finding and what describes it, in the formats that carry rules."""
    for report_format in (sarif, trivy_json, gitlab_security):
        yield from report_format.finding_rules(report)


def _has_one_about_secrets(findings: Iterable[tuple[list[Any], list[Any]]]) -> bool:
    """Whether one of the findings is about a secret and is not an advisory.

    Thousands of findings can share a rule or a suite, so each text is searched once.
    """
    is_advisory, is_about_secrets = map(lru_cache(maxsize=None), (_ADVISORY.match, _SECRET.search))
    for finding in findings:
        ids, others = ([text for text in part if isinstance(text, str)] for part in finding)
        if not any(map(is_advisory, ids)) and any(map(is_about_secrets, ids + others)):
            return True
    return False
