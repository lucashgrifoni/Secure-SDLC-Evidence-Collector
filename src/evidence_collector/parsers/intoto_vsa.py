"""SLSA Verification Summary Attestation (VSA) parser.

A VSA (https://slsa.dev/spec/v1.0/verification_summary) is an in-toto
attestation in which a *verifier* states that it evaluated one or more
artifacts against a policy and records the resulting SLSA levels. It is
release-readiness evidence in the purest sense: "an independent verifier
confirmed this artifact met level X", which is exactly the kind of signal
the collector normalizes — distinct from re-running the verification.

This parser reads a **raw in-toto Statement v1** carrying the VSA
predicate::

    {
      "_type": "https://in-toto.io/Statement/v1",
      "subject": [{"name": "...", "digest": {"sha256": "..."}}],
      "predicateType": "https://slsa.dev/verification_summary/v1",
      "predicate": {
        "verifier": {"id": "https://example.com/publication_verifier"},
        "timeVerified": "2026-06-17T00:00:00Z",
        "resourceUri": "pkg:...",
        "policy": {"uri": "https://example.com/policy", "digest": {...}},
        "verificationResult": "PASSED",
        "verifiedLevels": ["SLSA_BUILD_LEVEL_3"],
        "inputAttestations": [{"uri": "...", "digest": {...}}],
        "slsaVersion": "1.0"
      }
    }

The predicate fields ``verifier`` (with ``id``), ``resourceUri``,
``policy``, ``verificationResult``, and ``verifiedLevels`` are **required**
by the spec and by this parser: an incomplete or anonymous VSA is rejected
rather than normalized, so a malformed attestation can never make a
release-integrity control look met. ``timeVerified`` became **optional** in
SLSA v1.2 (it was required in v1.0), so its absence alone no longer rejects
the attestation. ``inputAttestations``, ``slsaVersion``, and ``policy.uri``
are also optional.

SLSA v1.2 (approved 2025-11-24) added the **Source Track**: the same
``verification_summary/v1`` predicate, but with ``verifiedLevels`` such as
``SLSA_SOURCE_LEVEL_1``..``SLSA_SOURCE_LEVEL_4``, a ``git+https://...``
``resourceUri``, subjects digested by ``gitCommit``, and the verified
branches/tags recorded under ``subject[*].annotations.sourceRefs``
(https://slsa.dev/spec/v1.2/verifying-source). This parser surfaces that
semantics — ``source_levels`` and ``source_refs`` — so a source VSA is
distinguishable from a build VSA in the normalized evidence.

Scope (see ``docs/limitations.md``): the collector records the *presence*
and the *stated* result of the VSA. It does **not** verify the VSA's
signature or re-evaluate the policy — DSSE-wrapped / signed envelopes
should be verified upstream; this parser consumes the decoded Statement.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from evidence_collector.parsers._common import (
    ParsedArtifact,
    ParseError,
    UnrecognizedFormatError,
    read_json_artifact,
)
from evidence_collector.parsers._intoto import is_own_output

VSA_PREDICATE_TYPE = "https://slsa.dev/verification_summary/v1"

# SLSA v1.2 Source Track prefix inside ``verifiedLevels``. Build levels
# (``SLSA_BUILD_LEVEL_*``) need no prefix constant: they are kept as-is in
# ``verified_levels`` and are never singled out.
SOURCE_LEVEL_PREFIX = "SLSA_SOURCE_LEVEL_"


@dataclass
class ParsedVsa:
    artifact: ParsedArtifact
    verification_result: str
    verifier_id: str
    resource_uri: str
    verified_levels: list[str]
    # Optional since SLSA v1.2 (required in v1.0).
    time_verified: str | None = None
    policy_uri: str | None = None
    slsa_version: str | None = None
    subject_name: str | None = None
    input_attestation_count: int = 0
    # SLSA v1.2 Source Track semantics, derived from the same predicate.
    source_levels: list[str] = field(default_factory=list)
    source_refs: list[str] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)


def _first_subject_name(data: dict[str, Any]) -> str | None:
    subjects = data.get("subject")
    if not isinstance(subjects, list):
        return None
    for entry in subjects:
        if isinstance(entry, dict):
            name = entry.get("name")
            if isinstance(name, str) and name:
                return name
    return None


def _source_refs(data: dict[str, Any]) -> list[str]:
    """Collect ``subject[*].annotations.sourceRefs`` (SLSA v1.2 Source Track).

    The verified branches/tags of a source VSA live as annotations on each
    subject. Order is preserved and duplicates across subjects are dropped.
    """
    refs: list[str] = []
    subjects = data.get("subject")
    if not isinstance(subjects, list):
        return refs
    for entry in subjects:
        if not isinstance(entry, dict):
            continue
        annotations = entry.get("annotations")
        if not isinstance(annotations, dict):
            continue
        for ref in _string_list(annotations.get("sourceRefs")):
            if ref not in refs:
                refs.append(ref)
    return refs


def _string_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str) and item]


def _optional_str(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def parse_vsa(path: str | Path) -> ParsedVsa:
    artifact, data = read_json_artifact(path)

    if data.get("predicateType") != VSA_PREDICATE_TYPE:
        raise ParseError(
            f"File {artifact.path} is not a SLSA VSA: expected predicateType "
            f"'{VSA_PREDICATE_TYPE}', got '{data.get('predicateType')}'."
        )

    if is_own_output(data):
        raise UnrecognizedFormatError(f"VSA {artifact.path} only carries what this tool wrote.")

    predicate = data.get("predicate")
    if not isinstance(predicate, dict):
        raise ParseError(f"VSA {artifact.path} is missing a 'predicate' object.")

    # Required VSA predicate fields per
    # https://slsa.dev/spec/v1.2/verification_summary. An incomplete or
    # anonymous VSA is rejected rather than silently treated as a passing
    # attestation that could satisfy a release-integrity control.
    verifier = predicate.get("verifier")
    verifier_id = _optional_str(verifier.get("id")) if isinstance(verifier, dict) else None
    if verifier_id is None:
        raise ParseError(f"VSA {artifact.path} is missing required field 'verifier.id'.")

    verification_result = _optional_str(predicate.get("verificationResult"))
    if verification_result is None:
        raise ParseError(f"VSA {artifact.path} is missing required field 'verificationResult'.")

    # Optional since SLSA v1.2: a spec-valid v1.2 VSA may omit timeVerified,
    # so its absence must not reject the attestation (it did under v1.0).
    time_verified = _optional_str(predicate.get("timeVerified"))

    resource_uri = _optional_str(predicate.get("resourceUri"))
    if resource_uri is None:
        raise ParseError(f"VSA {artifact.path} is missing required field 'resourceUri'.")

    policy = predicate.get("policy")
    if not isinstance(policy, dict):
        raise ParseError(f"VSA {artifact.path} is missing required field 'policy'.")

    verified_levels = _string_list(predicate.get("verifiedLevels"))
    if not verified_levels:
        raise ParseError(f"VSA {artifact.path} is missing required field 'verifiedLevels'.")

    input_attestations = predicate.get("inputAttestations")
    input_count = len(input_attestations) if isinstance(input_attestations, list) else 0

    # SLSA v1.2 Source Track: source levels share the verifiedLevels list
    # with build levels; the verified branches/tags live on the subjects.
    source_levels = [level for level in verified_levels if level.startswith(SOURCE_LEVEL_PREFIX)]

    return ParsedVsa(
        artifact=artifact,
        verification_result=verification_result.upper(),
        verifier_id=verifier_id,
        resource_uri=resource_uri,
        time_verified=time_verified,
        verified_levels=verified_levels,
        policy_uri=_optional_str(policy.get("uri")),
        slsa_version=_optional_str(predicate.get("slsaVersion")),
        subject_name=_first_subject_name(data),
        input_attestation_count=input_count,
        source_levels=source_levels,
        source_refs=_source_refs(data),
        raw=data,
    )
