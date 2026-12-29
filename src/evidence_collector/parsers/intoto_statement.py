"""Generic in-toto Statement ingestion — including predicates we do not know.

Before this parser, an in-toto Statement whose ``predicateType`` had no
dedicated route was **silently dropped**. The collector recognized SLSA
provenance, VSAs and release attestations; everything else fell through
the detector chain and was logged at debug level as "unrecognized
artifact". A user who exported a signed attestation and pointed the
collector at it got a bundle with no trace of it and no warning — the
same class of silent evidence loss as the mixed-JSONL bug.

This module closes that hole in two layers.

**Recognized predicates** get a real mapping, because in-toto vets them
and their shapes are stable:

* ``svr/v0.2`` — Simple Verification Result: a third party states which
  properties it verified. Lands as ``artifact_attestation``.
* ``test-result/v0.1`` — a test run with a ``PASSED`` / ``WARNED`` /
  ``FAILED`` verdict. Lands as ``test_result``.
* ``vulns/v0.2`` — a vulnerability scan with scanner identity and
  findings. Lands as ``sca_scan``, so it flows through the same
  enrichment lane as OSV and Trivy output.
* ``https://cyclonedx.org/bom`` and ``https://spdx.dev/Document``, with or
  without a version. The SBOM parser reads the predicate as it reads a file,
  and it lands as ``sbom``. A VEX, a CBOM or a CycloneDX declaration can come
  under the same types. One that lists no software stays a generic attestation.

**Everything else** becomes ``generic_attestation`` with the predicate
type recorded verbatim, and the collector emits a warning naming the
predicate it did not understand. Present-but-unmodelled is a far better
failure mode than absent-and-silent: the reviewer can see that something
was supplied and decide what it is worth.

Predicates that already have a dedicated parser are deliberately *not*
claimed here — see ``_is_claimed_elsewhere``.

Scope (see ``docs/limitations.md``): decoded, never verified.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from evidence_collector.parsers._common import ParsedArtifact, ParseError
from evidence_collector.parsers._intoto import (
    Subject,
    file_has_statement,
    named_subjects,
    read_statements,
)
from evidence_collector.parsers.intoto_provenance import SLSA_PROVENANCE_PREFIX
from evidence_collector.parsers.release_attestation import RELEASE_PREDICATE_TYPES
from evidence_collector.parsers.sbom import (
    ParsedSbom,
    describe_sbom,
    is_another_kind_of_bom,
    looks_like_sbom,
)

SVR_PREDICATE_TYPE = "https://in-toto.io/attestation/svr/v0.2"
TEST_RESULT_PREDICATE_TYPE = "https://in-toto.io/attestation/test-result/v0.1"
VULNS_PREDICATE_TYPE = "https://in-toto.io/attestation/vulns/v0.2"

# Written with a version or without: cosign writes the bare name, actions/attest
# ``https://spdx.dev/Document/v2.3``, and in-toto lists ``https://cyclonedx.org/bom/v1``.
SBOM_PREDICATE_TYPES = ("https://cyclonedx.org/bom", "https://spdx.dev/Document")

# Qualitative severity words we accept from a vulns predicate. The spec
# lets `severity.score` be either a word ("medium") or a number ("5.2"),
# and the method naming it is free-form. Anything outside this set is
# counted as `unknown` rather than guessed into a bucket — a mis-bucketed
# critical would silently change a release verdict.
_SEVERITY_BUCKETS = frozenset({"critical", "high", "medium", "low", "none", "info"})


@dataclass
class ParsedIntotoStatement:
    artifact: ParsedArtifact
    predicate_type: str
    envelope: str
    subjects: list[Subject] = field(default_factory=list)
    # Why the predicate was not read. None when it was.
    unread_reason: str | None = None
    # svr/v0.2
    verifier_id: str | None = None
    properties: list[str] = field(default_factory=list)
    time_created: str | None = None
    # test-result/v0.1
    test_result: str | None = None
    passed_tests: int = 0
    warned_tests: int = 0
    failed_tests: int = 0
    test_url: str | None = None
    # vulns/v0.2
    scanner_uri: str | None = None
    scanner_version: str | None = None
    vuln_ids: list[str] = field(default_factory=list)
    findings_count: dict[str, int] = field(default_factory=dict)
    # CycloneDX and SPDX
    sbom: ParsedSbom | None = None
    # Of the whole document. The rest of what is kept of an SBOM is a summary.
    sbom_digest: str = ""
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def recognized(self) -> bool:
        return self.unread_reason is None

    @property
    def subject_name(self) -> str | None:
        return self.subjects[0].name if self.subjects else None


def _optional_str(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def _string_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str) and item]


def _is_claimed_elsewhere(predicate_type: str) -> bool:
    """True for predicates whose dedicated parser reads *every* envelope.

    Those routes extract far more than this module can, so claiming them
    here would downgrade the evidence.

    The VSA predicate is deliberately **absent** from this list even
    though ``intoto_vsa.py`` exists. That parser reads a raw Statement
    only — a DSSE-wrapped or Sigstore-bundled VSA is invisible to it (a
    documented limitation: the payload is base64). Excluding the
    predicate here would mean a signed VSA is claimed by nobody and
    vanishes. Instead it falls through to this module and is recorded as
    a generic attestation. A raw-Statement VSA never reaches here: the
    collector's own VSA detector matches it first and returns.
    """
    return (
        predicate_type.startswith(SLSA_PROVENANCE_PREFIX)
        or predicate_type in RELEASE_PREDICATE_TYPES
    )


def _is_ingestable(predicate_type: str) -> bool:
    return not _is_claimed_elsewhere(predicate_type)


def file_has_ingestable_statement(path: Path) -> bool:
    """True when ``path`` holds an in-toto Statement that no dedicated
    parser already claims. Used by the local collector for detection;
    never raises on an unreadable file."""
    return file_has_statement(path, _is_ingestable)


def _extract_svr(predicate: dict[str, Any], parsed: ParsedIntotoStatement) -> None:
    verifier = predicate.get("verifier")
    if isinstance(verifier, dict):
        parsed.verifier_id = _optional_str(verifier.get("id"))
    parsed.properties = _string_list(predicate.get("properties"))
    parsed.time_created = _optional_str(predicate.get("timeCreated"))


def _extract_test_result(predicate: dict[str, Any], parsed: ParsedIntotoStatement) -> None:
    result = _optional_str(predicate.get("result"))
    parsed.test_result = result.upper() if result else None
    parsed.passed_tests = len(_string_list(predicate.get("passedTests")))
    parsed.warned_tests = len(_string_list(predicate.get("warnedTests")))
    parsed.failed_tests = len(_string_list(predicate.get("failedTests")))
    parsed.test_url = _optional_str(predicate.get("url"))


def _vuln_severity_bucket(entry: dict[str, Any]) -> str:
    """Return the severity bucket for one vulns result entry.

    ``severity`` is a list of ``{method, score}`` pairs; the same finding
    can carry both a qualitative NVD word and a numeric CVSS score. We
    take the first qualitative word we recognize and fall back to
    ``unknown`` — never parsing a number into a bucket, since the cut
    points differ per scoring system.
    """
    severities = entry.get("severity")
    if not isinstance(severities, list):
        return "unknown"
    for severity in severities:
        if not isinstance(severity, dict):
            continue
        score = _optional_str(severity.get("score"))
        if score and score.lower() in _SEVERITY_BUCKETS:
            return score.lower()
    return "unknown"


def _extract_vulns(predicate: dict[str, Any], parsed: ParsedIntotoStatement) -> None:
    scanner = predicate.get("scanner")
    if not isinstance(scanner, dict):
        return
    parsed.scanner_uri = _optional_str(scanner.get("uri"))
    parsed.scanner_version = _optional_str(scanner.get("version"))
    results = scanner.get("result")
    if not isinstance(results, list):
        return
    counts: dict[str, int] = {}
    for entry in results:
        if not isinstance(entry, dict):
            continue
        vuln_id = _optional_str(entry.get("id"))
        if vuln_id is None:
            continue
        parsed.vuln_ids.append(vuln_id)
        bucket = _vuln_severity_bucket(entry)
        counts[bucket] = counts.get(bucket, 0) + 1
    parsed.findings_count = counts


def _is_sbom_type(predicate_type: str) -> bool:
    return any(f"{predicate_type}/".startswith(f"{name}/") for name in SBOM_PREDICATE_TYPES)


def _extract_sbom(predicate: dict[str, Any], parsed: ParsedIntotoStatement) -> None:
    """Read the SBOM with the parser of the plain file. Raises ``ParseError`` if it is none."""
    what = f"the {parsed.predicate_type} predicate"
    if not looks_like_sbom(predicate):
        raise ParseError(f"{what} is not a CycloneDX or SPDX document in JSON")
    if is_another_kind_of_bom(predicate):
        raise ParseError(f"{what} is a VEX, a CBOM or a declaration, and lists no software")
    try:
        document = json.dumps(predicate)
    except RecursionError as exc:  # Python 3.14 reads deeper JSON than it writes
        raise ParseError(f"{what} is nested too deeply") from exc
    parsed.sbom_digest = hashlib.sha256(document.encode("utf-8")).hexdigest()
    parsed.sbom = describe_sbom(parsed.artifact, predicate)


def _build(
    artifact: ParsedArtifact,
    record: dict[str, Any],
    statement: dict[str, Any],
    envelope: str,
) -> ParsedIntotoStatement:
    predicate_type = statement["predicateType"]

    predicate = statement.get("predicate")
    if not isinstance(predicate, dict):
        # An unknown predicate with no body is still worth recording: the
        # Statement asserts *something* about the subject, and dropping it
        # is the behaviour this parser exists to end.
        predicate = {}

    parsed = ParsedIntotoStatement(
        artifact=artifact,
        predicate_type=predicate_type,
        envelope=envelope,
        subjects=named_subjects(statement),
        raw=record,
    )

    if predicate_type == SVR_PREDICATE_TYPE:
        _extract_svr(predicate, parsed)
    elif predicate_type == TEST_RESULT_PREDICATE_TYPE:
        _extract_test_result(predicate, parsed)
    elif predicate_type == VULNS_PREDICATE_TYPE:
        _extract_vulns(predicate, parsed)
    elif _is_sbom_type(predicate_type):
        try:
            _extract_sbom(predicate, parsed)
        except ParseError as exc:
            parsed.unread_reason = str(exc)
    else:
        parsed.unread_reason = f"unrecognized in-toto predicate {predicate_type}"

    return parsed


def parse_intoto_statements(path: str | Path) -> list[ParsedIntotoStatement]:
    """Return one parsed record per ingestable Statement in ``path``.

    This is the ingestion entry point. A JSONL can carry many attestations
    and this module's matcher accepts every predicate no dedicated parser
    claims, so taking only the first match dropped the rest with no warning
    — the exact failure mode this module was written to end.
    """
    artifact, found = read_statements(path, _is_ingestable, wanted="ingestable in-toto Statement")
    return [_build(artifact, record, statement, envelope) for record, statement, envelope in found]


def parse_intoto_statement(path: str | Path) -> ParsedIntotoStatement:
    """Return the first ingestable Statement in ``path``.

    Convenience wrapper kept for single-Statement callers and tests; the
    collector uses :func:`parse_intoto_statements` so nothing is dropped.
    """
    return parse_intoto_statements(path)[0]
