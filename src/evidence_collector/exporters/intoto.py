"""in-toto Statement v1 exporter.

Wraps a canonical :class:`EvidenceBundle` as an in-toto Statement
(predicateType ``https://github.com/lucashgrifoni/secure-sdlc-evidence-collector/predicate/sdlc-evidence/v1``)
so the bundle becomes self-describing supply-chain metadata that any
in-toto / Sigstore verifier can ingest without bespoke code.

Why this matters

* ``cosign sign-blob`` already covers signing the raw bundle.json, but
  the resulting signature carries no schema information — a verifier
  cannot tell from the cosign envelope alone that the blob is a Secure
  SDLC evidence bundle. Wrapping the bundle in an in-toto Statement
  declares the predicate type explicitly.

* in-toto v1 Statements are the input shape Sigstore consumes for
  ``cosign attest`` and what tools like GUAC, Kyverno, and OPA
  Gatekeeper recognize. Emitting Statement-shaped output here closes
  the gap to that ecosystem with zero changes to the bundle schema.

Spec references

* in-toto Statement v1: https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md
* DSSE envelope: https://github.com/secure-systems-lab/dsse/blob/master/envelope.md
* Sigstore cosign --new-bundle-format: https://blog.sigstore.dev/cosign-3-0-available/

Note on signing

This module ONLY produces the in-toto Statement; it does NOT sign it.
Signing should be performed externally (cosign keyless, ssh-keygen,
custom KMS). Keeping signing out of process keeps the collector free of
private-key handling, which is the right boundary for an audit tool.
"""

from __future__ import annotations

import base64
import json
import re
from datetime import UTC
from typing import Any, Literal

from evidence_collector import __version__
from evidence_collector.controls.waivers import bundle_clock, waived_control_ids
from evidence_collector.domain.digest import bundle_sha256
from evidence_collector.domain.enums import ControlEvaluationStatus, ReleaseStatus
from evidence_collector.domain.models import EvidenceBundle
from evidence_collector.exporters._uri import is_absolute_uri

# Declared explicitly because this module's constants are consumed from
# other modules (the CLI validates `--predicate-type` against
# PREDICATE_TYPE_NAMES). Without it, a same-module reachability check reads
# them as dead globals — CodeQL's py/unused-global-variable flagged exactly
# that. Naming the public surface is also the honest documentation of it.
__all__ = [
    "IN_TOTO_TYPE",
    "PREDICATE_TYPE",
    "PREDICATE_TYPE_EVIDENCE_BUNDLE",
    "PREDICATE_TYPE_NAMES",
    "PREDICATE_TYPE_SLSA_PROVENANCE",
    "PREDICATE_TYPE_SVR",
    "PREDICATE_TYPE_VSA",
    "PREDICATE_TYPE_WITNESS",
    "SVR_PROPERTY_PREFIX",
    "SVR_PROPERTY_RELEASE_READY",
    "VERIFIER_ID_BASE",
    "PredicateType",
    "VsaInputError",
    "build_dsse_envelope",
    "build_statement",
    "predicate_type_url",
]

IN_TOTO_TYPE = "https://in-toto.io/Statement/v1"

# Identity this collector claims when it acts as an in-toto *verifier*
# rather than as an evidence carrier. Versioned per the SVR spec's
# recommendation, so a consumer can tell which release produced a result.
VERIFIER_ID_BASE = "https://github.com/lucashgrifoni/secure-sdlc-evidence-collector"

# Project-native predicate type (default). Used when the consumer treats
# the bundle as self-describing evidence and does not need to plug into
# an external attestation ecosystem.
PREDICATE_TYPE = (
    "https://github.com/lucashgrifoni/secure-sdlc-evidence-collector/predicate/sdlc-evidence/v1"
)
PREDICATE_TYPE_EVIDENCE_BUNDLE = PREDICATE_TYPE

# Deprecated (ADR-0007, 2026-12-24): Witness does not define this type,
# and the predicate is the bundle.
PREDICATE_TYPE_WITNESS = "https://witness.dev/attestations/custom/sdlc-evidence/v0.1"

# Deprecated (ADR-0007, 2026-12-24): the predicate is the bundle, which
# has no buildDefinition or runDetails, so it is not SLSA provenance.
PREDICATE_TYPE_SLSA_PROVENANCE = "https://slsa.dev/provenance/v1"

# SVR (Simple Verification Result) variant. in-toto vetted this predicate
# for exactly what this project produces: "evidence that an artifact has
# been evaluated against one or more policies". Unlike the three variants
# above, an SVR Statement does NOT carry the bundle as its predicate — it
# carries a real SVR predicate (see ``_svr_predicate``). Advertising
# ``svr/v0.2`` while shipping a bundle-shaped body would hand a consumer a
# predicate that fails its own schema, which is the opposite of the
# guarantee this project sells.
PREDICATE_TYPE_SVR = "https://in-toto.io/attestation/svr/v0.2"

# SLSA Verification Summary Attestation. The only variant about the artifact
# of the release and not about the bundle (see ``_vsa_predicate``).
PREDICATE_TYPE_VSA = "https://slsa.dev/verification_summary/v1"

PredicateType = Literal["evidence-bundle", "witness", "slsa-provenance", "svr", "vsa"]

_PREDICATE_TYPE_BY_NAME: dict[PredicateType, str] = {
    "evidence-bundle": PREDICATE_TYPE_EVIDENCE_BUNDLE,
    "witness": PREDICATE_TYPE_WITNESS,
    "slsa-provenance": PREDICATE_TYPE_SLSA_PROVENANCE,
    "svr": PREDICATE_TYPE_SVR,
    "vsa": PREDICATE_TYPE_VSA,
}

# Prefix for the strings in the SVR ``properties`` array. The spec has no
# enum for these: it says they SHOULD be scoped by the framework or the
# verifier's policy rules (its own examples use `AMPEL_`, `CONFORMA_`,
# `SLSA_`). This is our scope.
SVR_PROPERTY_PREFIX = "SDLC_EVIDENCE_"

# Emitted alongside the per-control properties when the bundle's own
# verdict is `ready`. It is the single property a deployment gate is most
# likely to want, and deriving it downstream would mean re-implementing
# the criticality rules the collector already applied.
SVR_PROPERTY_RELEASE_READY = f"{SVR_PROPERTY_PREFIX}RELEASE_READY"


# Single source of truth for the accepted ``--predicate-type`` values. The
# CLI validates against this rather than repeating the list, so a new
# variant cannot be registered here and stay silently unreachable there.
PREDICATE_TYPE_NAMES: tuple[str, ...] = tuple(_PREDICATE_TYPE_BY_NAME)


# No version: verifiers compare this id as text. The path is needed: `is_own_output`
# knows an id under the project's URL as ours, here and in 4.3.5 and 4.3.6, but
# not the URL alone.
_VSA_VERIFIER_ID = f"{VERIFIER_ID_BASE}/release-verdict"

_SHA256_DIGEST = re.compile(r"sha256:([0-9a-f]{64})", re.IGNORECASE)
_DRIVE = re.compile(r"[A-Za-z]:")
_USER_INFORMATION = re.compile(r"[^:/?#]+://[^/?#]*@")


class VsaInputError(ValueError):
    """A fact that a VSA has to state is missing or cannot be used."""


def predicate_type_url(name: PredicateType) -> str:
    """Return the canonical URL for a registered predicate-type name.

    Centralising this mapping keeps the CLI and exporter in agreement
    on the wire format and lets future predicate-type variants be added
    without touching every caller.
    """
    return _PREDICATE_TYPE_BY_NAME[name]


def _bundle_payload(bundle: EvidenceBundle) -> dict[str, Any]:
    """Return the bundle as a ``dict`` with timestamps preserved.

    The Statement embeds the full bundle as the predicate. Volatile
    fields (``bundle_id``, ``generated_at``, ``collected_at``,
    ``evaluated_at``, ``enriched_at``) ARE preserved here because the
    Statement is a moment-in-time snapshot — readers who want
    structural-only equivalence should re-normalize via
    :func:`evidence_collector.domain.digest.normalize_bundle`.
    """
    payload: dict[str, Any] = json.loads(bundle.model_dump_json(exclude_none=False))
    return payload


def _subject_for_bundle(bundle: EvidenceBundle) -> list[dict[str, Any]]:
    """Build the in-toto ``subject`` list for the wrapped bundle.

    One subject per bundle: the bundle itself, identified by its
    structural SHA-256 (the same hash ``sdlc-evidence verify`` would
    print). Using the structural hash, not the on-disk hash, means the
    Statement remains valid across cosmetic JSON re-serialisations.
    """
    subject_name = f"sdlc-evidence/{bundle.application.repository}@{bundle.release.release_id}"
    return [
        {
            "name": subject_name,
            "digest": {"sha256": bundle_sha256(bundle)},
        }
    ]


def _svr_predicate(bundle: EvidenceBundle) -> dict[str, Any]:
    """Return an SVR v0.2 predicate summarising this bundle's verdict.

    Per https://in-toto.io/attestation/svr/v0.2 the predicate carries
    exactly three required fields — ``verifier`` (with ``id`` and
    ``policies``), ``timeCreated``, and ``properties``.

    ``properties`` lists what *passed*: one entry per control the bundle
    evaluated as MET, plus ``SDLC_EVIDENCE_RELEASE_READY`` when the
    bundle's own verdict is `ready`. Controls that are partial, missing,
    waived, or not-applicable are deliberately absent — SVR states
    verified properties, so "not listed" must mean "not asserted" rather
    than "asserted as failing".

    ``timeCreated`` reuses the bundle's ``generated_at`` rather than the
    wall clock, so the Statement stays a pure function of its input and
    re-running the export on the same bundle is byte-identical.

    ``policies`` is an empty array, which the spec explicitly permits. The
    catalog that the bundle records since schema 2.1.0 could go there, but
    that would change the bytes of an output that exists.
    """
    return {
        "verifier": {
            "id": f"{VERIFIER_ID_BASE}/v{__version__}",
            "policies": [],
        },
        "timeCreated": bundle.generated_at.isoformat().replace("+00:00", "Z"),
        "properties": _passed_properties(bundle),
    }


def _passed_properties(bundle: EvidenceBundle) -> list[str]:
    properties = sorted(
        f"{SVR_PROPERTY_PREFIX}{evaluation.control_id}_PASSED"
        for evaluation in bundle.control_evaluations
        if evaluation.evaluation_status is ControlEvaluationStatus.MET
    )
    if bundle.summary.release_status is ReleaseStatus.READY:
        properties.append(SVR_PROPERTY_RELEASE_READY)
    return properties


def _vsa_subject(bundle: EvidenceBundle) -> list[dict[str, Any]]:
    """The artifact of the release, with the bundle and its waived controls as an annotation."""
    recorded = bundle.release.artifact_digest
    make_again = "Make the bundle again with run --artifact-digest sha256:<64 hex digits>"
    if recorded is None:
        raise VsaInputError(f"the bundle records no digest of the artifact. {make_again}")
    digest = _SHA256_DIGEST.fullmatch(recorded)
    if digest is None:
        raise VsaInputError(
            "the digest of the artifact in the bundle is not sha256: and 64 hex digits. "
            f"{make_again}"
        )
    evaluated: dict[str, Any] = {"sha256": bundle_sha256(bundle)}
    if waived := waived_control_ids(bundle):
        evaluated["waivedControls"] = waived
    return [
        {
            "name": f"{bundle.application.repository}@{bundle.release.release_id}",
            "digest": {"sha256": digest.group(1).lower()},
            "annotations": {"sdlcEvidenceBundle": evaluated},
        }
    ]


def _vsa_predicate(bundle: EvidenceBundle, resource_uri: str | None) -> dict[str, Any]:
    """Return a SLSA VSA v1 predicate with the verdict of this bundle.

    See https://slsa.dev/spec/v1.2/verification_summary. A VSA can only say
    PASSED or FAILED, and only a ``ready`` release is PASSED.
    ``inputAttestations`` and ``slsaVersion`` are left out: the collector
    does not verify the attestations it reads and states no SLSA level.
    """
    catalog = bundle.catalog
    if catalog is None:
        raise VsaInputError(
            "the bundle does not record its control catalog, which is the policy of a VSA. "
            "Make the bundle again with this version"
        )
    ready = bundle.summary.release_status is ReleaseStatus.READY
    verified = bundle_clock(bundle).astimezone(UTC)
    return {
        "verifier": {"id": _VSA_VERIFIER_ID},
        "timeVerified": verified.isoformat().replace("+00:00", "Z"),
        "resourceUri": _shareable_uri(resource_uri),
        "policy": {
            "uri": _digest_uri(catalog.sha256),
            "digest": {"sha256": catalog.sha256},
        },
        "verificationResult": "PASSED" if ready else "FAILED",
        "verifiedLevels": _passed_properties(bundle) if ready else ["FAILED"],
    }


def _digest_uri(sha256: str) -> str:
    """The RFC 6920 name of a file: a URI for a catalog that has no address of its own."""
    name = base64.urlsafe_b64encode(bytes.fromhex(sha256)).decode("ascii").rstrip("=")
    return f"ni:///sha-256;{name}"


def _shareable_uri(uri: str | None) -> str:
    """Return ``uri`` when it means the same on every machine and holds no user information.

    No message quotes it, because the user information can be a password.
    """
    if uri and _DRIVE.match(uri):
        raise VsaInputError(
            "--resource-uri starts with one letter and a colon, like a path on a Windows drive"
        )
    if not uri or not is_absolute_uri(uri):
        raise VsaInputError(
            "--resource-uri has to be the absolute URI that consumers fetch the artifact from, "
            "for example pkg:pypi/payments-api@1.2.3"
        )
    if uri.lower().startswith("file:"):
        raise VsaInputError("--resource-uri names a file on one machine")
    if _USER_INFORMATION.match(uri):
        raise VsaInputError(
            "--resource-uri has user information before the host, which can be a password. "
            "Take out what is between // and @"
        )
    return uri


def build_statement(
    bundle: EvidenceBundle,
    *,
    predicate_type: PredicateType = "evidence-bundle",
    resource_uri: str | None = None,
) -> dict[str, Any]:
    """Return an in-toto Statement v1 dict that wraps ``bundle``.

    The ``predicate_type`` parameter selects which predicateType URI is
    advertised:

    * ``evidence-bundle`` (default) — project-native predicate type
      (``…/predicate/sdlc-evidence/v1``). Use when the consumer expects
      raw Secure SDLC evidence semantics.
    * ``witness`` — deprecated, and the CLI warns about it. The bundle
      under a ``witness.dev`` type that Witness does not define.
    * ``slsa-provenance`` — deprecated, and the CLI warns about it. The
      bundle under ``https://slsa.dev/provenance/v1``, without the
      ``buildDefinition`` and ``runDetails`` that this type requires.
    * ``svr`` — in-toto SVR v0.2. **Its predicate is not the
      bundle**: it emits a real SVR body summarising which
      controls passed. Use it where a policy engine gates on verified
      properties rather than on raw evidence. The bundle itself is not
      carried, so a consumer who needs the underlying evidence should
      take one of the three variants above (or the bundle) as well.
    * ``vsa`` — SLSA Verification Summary v1: the verdict, about the
      artifact whose digest the bundle records. It needs ``resource_uri``,
      the URI that consumers fetch the artifact from, and raises
      :class:`VsaInputError` when a fact it has to state is missing.

    The output is plain JSON-serialisable types so callers can write
    it to disk with ``json.dumps`` and feed it directly to ``cosign
    attest --predicate <file>``.
    """
    if predicate_type == "vsa":
        subject = _vsa_subject(bundle)
        predicate = _vsa_predicate(bundle, resource_uri)
    else:
        subject = _subject_for_bundle(bundle)
        predicate = _svr_predicate(bundle) if predicate_type == "svr" else _bundle_payload(bundle)
    return {
        "_type": IN_TOTO_TYPE,
        "predicateType": predicate_type_url(predicate_type),
        "subject": subject,
        "predicate": predicate,
    }


def build_dsse_envelope(statement: dict[str, Any]) -> dict[str, Any]:
    """Return an unsigned DSSE envelope wrapping ``statement``.

    The envelope is shaped to match what ``cosign sign-blob`` consumes
    as a pre-signed input. Signatures are intentionally empty: signing
    is the deployer's responsibility, not the collector's.
    """
    payload_bytes = json.dumps(statement, sort_keys=True).encode("utf-8")
    payload_b64 = base64.standard_b64encode(payload_bytes).decode("ascii")
    return {
        "payloadType": "application/vnd.in-toto+json",
        "payload": payload_b64,
        "signatures": [],
    }
