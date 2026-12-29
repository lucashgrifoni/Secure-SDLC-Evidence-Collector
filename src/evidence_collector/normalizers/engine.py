"""Normalizers: parsed artifact → NormalizedEvidence.

Each normalizer takes one parser output (or GitHub collector payload) plus a
`ReleaseContext` and produces a canonical `NormalizedEvidence`. Normalizers
know about release context, but remain free of IO concerns.

Heuristics for evidence classification:

- SARIF produced by Semgrep, SonarQube, Snyk Code, or CodeQL is classified
  as `sast_scan`. SARIF produced by Gitleaks, Trufflehog, or similar tools
  is classified as `secrets_scan`. SARIF produced by Trivy/Grype/Snyk
  (dependencies) is classified as `sca_scan`. SARIF produced by Checkov,
  KICS, tfsec (driver name `defsec`), Terrascan, Snyk IaC, TFLint, Kubescape,
  KubeLinter or Hadolint is classified as `iac_scan`. When the tool is unknown,
  the caller can override via `evidence_type_override`.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
from collections.abc import Callable, Iterable
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from evidence_collector.domain.enums import (
    ConfidenceLevel,
    EvidenceStatus,
    EvidenceType,
    SubjectType,
)
from evidence_collector.domain.models import (
    EvidenceClassification,
    EvidenceSource,
    NormalizedEvidence,
    RawEvidenceRef,
    ReleaseContext,
)
from evidence_collector.domain.text import cut, fit
from evidence_collector.parsers._common import ParsedArtifact
from evidence_collector.parsers.attestation import ParsedAttestation
from evidence_collector.parsers.croissant import ParsedCroissant
from evidence_collector.parsers.garak import ParsedGarak
from evidence_collector.parsers.gitlab_security import (
    SCAN_STATUSES,
    ParsedGitLabSecurityReport,
)
from evidence_collector.parsers.inspect_eval import ParsedInspectEval
from evidence_collector.parsers.intoto_provenance import ParsedProvenance
from evidence_collector.parsers.intoto_statement import (
    SVR_PREDICATE_TYPE,
    TEST_RESULT_PREDICATE_TYPE,
    VULNS_PREDICATE_TYPE,
    ParsedIntotoStatement,
)
from evidence_collector.parsers.intoto_vsa import ParsedVsa
from evidence_collector.parsers.junit import ParsedJUnit
from evidence_collector.parsers.lm_eval import ParsedLmEval
from evidence_collector.parsers.model_card import ParsedModelCard
from evidence_collector.parsers.osv import ParsedOsv
from evidence_collector.parsers.promptfoo import ParsedPromptfoo
from evidence_collector.parsers.registry_attestation import ParsedRegistryAttestation
from evidence_collector.parsers.release_attestation import ParsedReleaseAttestation
from evidence_collector.parsers.sarif import ParsedSarif
from evidence_collector.parsers.sbom import ParsedSbom
from evidence_collector.parsers.trivy_json import ParsedTrivyJson
from evidence_collector.parsers.zap import ParsedZap
from evidence_collector.paths import relative_to_root
from evidence_collector.text import well_formed

_SAST_TOOLS: frozenset[str] = frozenset(
    {
        "semgrep",
        "sonarqube",
        "sonar",
        "snyk-code",
        "codeql",
        "bandit",
        "brakeman",
        "eslint",
    }
)
# Infrastructure-as-code scanners. Checkov sat in the SAST set, so a
# Terraform-only scan met the SAST control at high classification confidence.
# "defsec" is the driver name tfsec writes (v1.28.14), after the library
# that formats its SARIF. Hadolint has written both of its names. The set is
# asked before _SCA_TOOLS, whose "snyk" matches "Snyk IaC" too.
_IAC_TOOLS: frozenset[str] = frozenset(
    {
        "checkov",
        "kics",
        "tfsec",
        "defsec",
        "terrascan",
        "snyk-iac",
        "tflint",
        "kubescape",
        "kube-linter",
        "hadolint",
        "haskell-dockerfile-linter",
    }
)
_SCA_TOOLS: frozenset[str] = frozenset(
    {
        "trivy",
        "grype",
        "snyk",
        "dependency-check",
        "owasp-dependency-check",
        "osv-scanner",
        "pip-audit",
        "pip_audit",
        "safety",
        "npm-audit",
        "yarn-audit",
        "retire.js",
        "retire",
    }
)
_SECRETS_TOOLS: frozenset[str] = frozenset(
    {
        "gitleaks",
        "trufflehog",
        "detect-secrets",
        "noseyparker",
    }
)
# SARIF producers whose results are not scan evidence of any modelled type.
# OpenSSF Scorecard reports repository posture checks (branch protection,
# pinned dependencies, ...); with no token matching it fell back to
# `sast_scan` and, lacking high/critical results, satisfied SSDF-PW.7.
_UNSUPPORTED_SARIF_TOOLS: frozenset[str] = frozenset({"scorecard"})
# The driver name of the gap log `sdlc-evidence sarif` writes (TOOL_NAME in
# exporters/sarif_gaps.py). That log reports unmet controls; it is not a scan.
# Left in a later --artifacts-dir it fell back to `sast_scan`, and a log from
# a ready release, having no results, met SSDF-PW.7 as a passing SAST scan.
# Matched exactly: it is a name this tool writes, not a family of producers.
_SELF_SARIF_DRIVER = "secure-sdlc-evidence-collector"

# The longest value the model accepts in the fields a tool's own text reaches.
_NAME_MAX = 100
_DRIVER_NAME_MAX = 120
_VERSION_MAX = 60
_SUBJECT_MAX = 500
_SUMMARY_MAX = 1000

# What `--commit-sha` accepts. A revision number of another version control
# system is not comparable with it.
_COMMIT = re.compile(r"[0-9a-f]{7,64}", re.IGNORECASE)

logger = logging.getLogger(__name__)


def _shorten(
    metadata: dict[str, Any],
    field: str,
    value: str,
    limit: int,
    by: Callable[[str, int], str] = cut,
) -> str:
    """Bring a value down to its field and keep it whole in ``metadata.full_values``.

    The model refuses a longer value, which would cost the whole evidence.
    """
    shown = by(value, limit)
    if shown != value:
        kept = metadata.get("full_values")  # an attestation brings its own metadata
        metadata["full_values"] = {**(kept if isinstance(kept, dict) else {}), field: value}
    return shown


def _shorten_version(metadata: dict[str, Any], version: str | None) -> str | None:
    return None if version is None else _shorten(metadata, "version", version, _VERSION_MAX)


def _other_commits(release: ReleaseContext, declared: Iterable[str]) -> list[str]:
    """The commits a file names, when none of them is the release commit."""
    commits = list(dict.fromkeys(commit for commit in declared if _COMMIT.fullmatch(commit)))
    return commits if _release_commit_match(release, *commits) is False else []


def _made_for(commits: list[str], release: ReleaseContext) -> str:
    return f"made for commit {', '.join(commits)}, not the release commit {release.commit_sha}"


def _note_other_commit(
    metadata: dict[str, Any], summary: str, release: ReleaseContext, declared: Iterable[str]
) -> str:
    """Say in the record that its file was made for another commit, when it was.

    Status and confidence stay as they are: refusing the file would change the
    verdict of input accepted today. A file that declares no commit, or the
    release commit, keeps its exact record.
    """
    commits = _other_commits(release, declared)
    if not commits:
        return summary
    metadata["declared_commits"] = commits
    metadata["release_commit_match"] = False
    return fit(f"{summary}; {_made_for(commits, release)}", _SUMMARY_MAX)


def stale_clean_trivy_reason(parsed: ParsedTrivyJson, release: ReleaseContext) -> str | None:
    """Why a Trivy report with no finding is reported, when it is of another commit.

    Such a report gives no evidence, so there is no record to note it in.
    """
    commits = _other_commits(release, [parsed.commit] if parsed.commit else [])
    return f"No findings, so no evidence, and {_made_for(commits, release)}" if commits else None


def _driver_matches(tool_name: str, tokens: frozenset[str]) -> bool:
    """Whether a SARIF driver name contains one of ``tokens``.

    Punctuation and whitespace are normalized so "Snyk Code", "snyk-code",
    "snykcode", and "snyk_code" all match the same token. Without this, a
    SAST driver whose name happens to use a different separator falls
    through to the SCA bucket (false-positive risk tracked in
    docs/limitations.md §2).
    """
    lowered = tool_name.lower()
    normalized = lowered.replace("-", " ").replace("_", " ").replace("/", " ")
    compact = normalized.replace(" ", "")
    for token in tokens:
        token_norm = token.replace("-", " ").replace("_", " ")
        token_compact = token_norm.replace(" ", "")
        if token_norm in normalized or token_compact in compact or token in lowered:
            return True
    return False


def unsupported_sarif_reason(tool_name: str) -> str | None:
    """Why a SARIF run is not scan evidence of any modelled type, or ``None``.

    Such a run must not be classified at all: the fallback would record it
    as `sast_scan`. The local collector skips these runs; see
    docs/limitations.md §2.
    """
    if tool_name.strip().lower() == _SELF_SARIF_DRIVER:
        return "this collector's own gap report lists unmet controls, not scan results"
    if _driver_matches(tool_name, _UNSUPPORTED_SARIF_TOOLS):
        return "OpenSSF Scorecard reports repository posture checks, which no evidence type models"
    return None


def is_unsupported_sarif_driver(tool_name: str) -> bool:
    """Whether a SARIF run comes from a tool no evidence type models."""
    return unsupported_sarif_reason(tool_name) is not None


def _new_evidence_id(prefix: str, *parts: str) -> str:
    """Return a deterministic evidence id built from `prefix` + a digest of
    the tuple of string parts. Any caller that passes the same parts gets
    the same id, which makes the whole bundle reproducible across runs on
    identical inputs (see `docs/limitations.md §8`).
    """
    digest = hashlib.sha256("||".join(parts).encode("utf-8")).hexdigest()[:12]
    return f"{prefix}-{digest}"


def _strip_root(value: str, root: str | None) -> str:
    """Rewrite a scanner-reported location against the artifact root.

    Scanners report where *they* looked, which on a filesystem scan is a local
    *absolute* path. Only absolute values are considered, and that restriction
    is the whole correctness argument.

    Passing relative values through `relative_to_root` resolved them against
    the process working directory. Whenever that directory was inside the
    artifact root — running from `<repo>/services/api` with
    `--artifact-root <repo>` — a container-image reference matched and was
    rewritten: `acme/api:1.0` became `services\\api\\acme\\api:1.0`, and a
    Trivy target of `Java` became `services\\api\\Java`. That inserts the
    collector's own directory layout into fields that never held a path, and
    makes bundle content depend on where the command happened to be run from,
    which nothing else in this codebase does.

    Values that are not absolute paths under the root — image references,
    remote targets, package coordinates — come back **verbatim**, not
    round-tripped through `Path`: on Windows that alone would rewrite the
    separator in `acme/api:1.0`.

    Scanners also *decorate* the path rather than reporting it bare. Trivy
    composes an OS-package target as `<path> (<family> <version>)`; a CycloneDX
    subject arrives as `<name>@<version>`, and the name is the scanned
    directory. Requiring the whole string to be a path meant one trailing
    decoration made the strip fail and the value shipped verbatim — a bundle
    carrying `artifact_name: "."` beside a `targets[0]` with the full local
    path, both derived from the same string. So a leading path *prefix* is
    recognised too, and only the prefix is rewritten.

    That is deliberately not a list of decoration patterns. The prefix must
    still be an absolute path under the root, which is what keeps
    `acme/api:1.0 (debian 12)` and `pkg:pypi/app@1.0` untouched, and it does
    not need to be extended each time a scanner invents a new suffix.

    The prefix must also end where the root's last segment ends. `/tmp/repo`
    is a string prefix of `/tmp/repo-old/image`, a sibling directory, and
    stripping it produced `.-old/image`. A character that could continue a
    directory name disqualifies the match; a separator, a space or `@` does
    not.
    """
    if not root or not value:
        return value
    stripped = _strip_absolute(value, root)
    if stripped is not None:
        return stripped
    for base in _root_spellings(root):
        if os.path.normcase(value).startswith(os.path.normcase(base)):
            head, tail = value[: len(base)], value[len(base) :]
            if tail and _continues_a_name(tail[0]):
                continue
            inner = _strip_absolute(head, base)
            if inner is not None:
                return inner + tail
    return value


def _continues_a_name(char: str) -> bool:
    """Whether `char`, right after the root, would extend its last segment."""
    return char.isalnum() or char in "-_.+~"


def _root_spellings(root: str) -> list[str]:
    """The forms the artifact root can appear in inside a scanner's own string.

    Text read from a report is well formed, so these are too.
    """
    base = Path(root).expanduser()
    spellings = [well_formed(str(base))]
    try:
        resolved = well_formed(str(base.resolve()))
    except OSError:  # pragma: no cover - depends on filesystem state
        return spellings
    if resolved not in spellings:
        spellings.append(resolved)
    # Longest first, so a root that is a prefix of its own resolved form does
    # not strip the shorter one and leave the rest of the path behind.
    return sorted(spellings, key=len, reverse=True)


def _strip_absolute(value: str, root: str) -> str | None:
    """Return `value` relative to `root`, or None if it is not a path under it."""
    candidate = Path(value)
    if not candidate.is_absolute():
        return None
    relative = relative_to_root(candidate, root)
    if relative == candidate:
        return None
    return str(relative)


def _raw_ref(artifact: ParsedArtifact, root: str | None = None) -> RawEvidenceRef:
    return RawEvidenceRef(
        artifact_path=well_formed(relative_to_root(artifact.path, root).as_posix()),
        integrity_hash=artifact.integrity_hash,
        content_type=artifact.content_type,
        size_bytes=artifact.size_bytes,
    )


def _classify_sarif(tool_name: str, override: EvidenceType | None) -> EvidenceType:
    """Classify a SARIF run by driver name.

    See :func:`_classify_sarif_with_provenance` when the caller also
    needs the classification provenance (driver match vs fallback vs
    explicit override).
    """
    return _classify_sarif_with_provenance(tool_name, override)[0]


def is_known_scanner(tool_name: str) -> bool:
    """Whether one of the lists above has ``tool_name``.

    ``pack`` leaves out the results of any other. Before a scanner joins a list, look in its
    rules for one that quotes a secret under a name that does not say so.
    """
    return _classify_sarif_with_provenance(tool_name, None)[1].reason != "fallback_sast"


def _classify_sarif_with_provenance(
    tool_name: str, override: EvidenceType | None
) -> tuple[EvidenceType, EvidenceClassification]:
    """Classify a SARIF run and report the provenance of the decision.

    Returns ``(evidence_type, classification)`` so callers can populate
    the first-class ``classification`` field on the resulting
    ``NormalizedEvidence``. The classification taxonomy is:

    * ``manual_override`` — the caller passed ``evidence_type_override``
      explicitly, MEDIUM confidence (human intent, not a machine match).
    * ``driver_match`` — the driver name matched one of the curated
      tool token sets, HIGH confidence.
    * ``fallback_sast`` — no token matched and the heuristic defaulted
      to ``sast_scan``, LOW confidence. See ``docs/limitations.md §2``.
    """
    driver_name = cut(tool_name, _DRIVER_NAME_MAX)
    if override is not None:
        return override, EvidenceClassification(
            confidence=ConfidenceLevel.MEDIUM,
            reason="manual_override",
            driver_name=driver_name,
        )

    def _matches(tokens: frozenset[str]) -> bool:
        return _driver_matches(tool_name, tokens)

    # Order matters: check SAST first so composite tools (e.g., "Snyk Code"
    # where both "snyk" and "snyk-code" can match) are labelled as SAST,
    # which is more specific than SCA.
    if _matches(_SAST_TOOLS):
        return EvidenceType.SAST_SCAN, EvidenceClassification(
            confidence=ConfidenceLevel.HIGH,
            reason="driver_match",
            driver_name=driver_name,
        )
    if _matches(_IAC_TOOLS):
        return EvidenceType.IAC_SCAN, EvidenceClassification(
            confidence=ConfidenceLevel.HIGH,
            reason="driver_match",
            driver_name=driver_name,
        )
    if _matches(_SECRETS_TOOLS):
        return EvidenceType.SECRETS_SCAN, EvidenceClassification(
            confidence=ConfidenceLevel.HIGH,
            reason="driver_match",
            driver_name=driver_name,
        )
    if _matches(_SCA_TOOLS):
        return EvidenceType.SCA_SCAN, EvidenceClassification(
            confidence=ConfidenceLevel.HIGH,
            reason="driver_match",
            driver_name=driver_name,
        )
    return EvidenceType.SAST_SCAN, EvidenceClassification(
        confidence=ConfidenceLevel.LOW,
        reason="fallback_sast",
        driver_name=driver_name,
    )


def _sarif_status(findings_count: dict[str, int]) -> EvidenceStatus:
    blocking = findings_count.get("critical", 0) + findings_count.get("high", 0)
    if blocking > 0:
        return EvidenceStatus.FAILED
    return EvidenceStatus.PASSED


def _sarif_run_status(parsed: ParsedSarif, evidence_type: EvidenceType) -> EvidenceStatus:
    """Status of one SARIF run.

    A run whose invocation reports ``executionSuccessful: false`` did not
    scan, so it is ``invalid`` (as a JUnit report with no executed test is)
    and cannot satisfy a control. In a secrets scan an open result is a
    detected secret unless its kind reports no problem (``pass``,
    ``notApplicable``, ``informational``), so one such result fails the scan
    whatever its level; the counts keep the level the scanner reported.
    """
    if parsed.execution_failed:
        return EvidenceStatus.INVALID
    if evidence_type == EvidenceType.SECRETS_SCAN and parsed.problem_count > 0:
        return EvidenceStatus.FAILED
    return _sarif_status(parsed.findings_count)


def _sarif_summary(parsed: ParsedSarif, evidence_type: EvidenceType) -> str:
    blocking = parsed.findings_count.get("critical", 0) + parsed.findings_count.get("high", 0)
    tool_name = cut(parsed.tool_name, _NAME_MAX)
    if parsed.execution_failed:
        summary = (
            f"{tool_name} reported that its scan did not complete "
            f"(executionSuccessful=false), so this file does not show that a scan ran"
        )
    else:
        summary = (
            f"{tool_name} reported {parsed.total_findings} findings (high/critical={blocking})"
        )
    notes: list[str] = []
    if parsed.results_absent and not parsed.execution_failed:
        notes.append("the run has no results array, so its findings are unknown")
    if parsed.tool_error_count:
        notes.append(f"the tool reported {parsed.tool_error_count} error notification(s)")
    if parsed.suppressed_count:
        notes.append(f"{parsed.suppressed_count} suppressed result(s) not counted")
    if (
        evidence_type == EvidenceType.SECRETS_SCAN
        and parsed.problem_count > 0
        and blocking == 0
        and not parsed.execution_failed
    ):
        notes.append("any finding fails a secrets scan")
    return "; ".join([summary, *notes])


def normalize_sarif(
    parsed: ParsedSarif,
    release: ReleaseContext,
    *,
    evidence_type_override: EvidenceType | None = None,
    artifact_root: str | None = None,
) -> NormalizedEvidence:
    unsupported = unsupported_sarif_reason(parsed.tool_name)
    if evidence_type_override is None and unsupported is not None:
        raise ValueError(
            f"SARIF from {parsed.tool_name!r} is not classified as a scan: {unsupported}"
        )
    evidence_type, classification = _classify_sarif_with_provenance(
        parsed.tool_name, evidence_type_override
    )
    status = _sarif_run_status(parsed, evidence_type)
    prefix = {
        EvidenceType.SAST_SCAN: "sast",
        EvidenceType.SCA_SCAN: "sca",
        EvidenceType.SECRETS_SCAN: "secrets",
        EvidenceType.IAC_SCAN: "iac",
    }.get(evidence_type, "scan")
    # When the classification fell through to the SAST default we cannot
    # claim HIGH overall confidence for the record either: the evidence
    # type itself is a heuristic guess. Reflect that on the existing
    # ``confidence`` field so consumers that ignore ``classification``
    # still see the weakened signal.
    #
    # The same holds when the run itself casts doubt on its result: it failed,
    # it exported no results array, or the tool raised error notifications
    # (Semgrep 1.179.0 writes executionSuccessful=true and an error notice
    # when a rule does not parse, then exits 2). Each of these is recorded in
    # metadata only when it occurs, so a plain run keeps its exact record.
    doubtful_run = (
        parsed.execution_failed
        or parsed.results_absent
        or parsed.tool_error_count > 0
        or parsed.invalid_level_count > 0
    )
    overall_confidence = (
        ConfidenceLevel.LOW
        if classification.reason == "fallback_sast" or doubtful_run
        else ConfidenceLevel.HIGH
    )
    metadata: dict[str, Any] = {}
    if parsed.execution_failed:
        metadata["execution_successful"] = False
    elif parsed.results_absent:
        metadata["results_absent"] = True
    if parsed.tool_error_count:
        metadata["tool_error_notifications"] = parsed.tool_error_count
    if parsed.suppressed_count:
        metadata["suppressed_count"] = parsed.suppressed_count
    if parsed.invalid_level_count:
        metadata["invalid_level_count"] = parsed.invalid_level_count
        logger.warning(
            "SARIF run from %s in %s has %d result(s) with a level that SARIF does not "
            "define (none, note, warning, error); they were counted as medium and the "
            "record is at low confidence",
            parsed.tool_name,
            parsed.artifact.path.name,
            parsed.invalid_level_count,
        )
    if not parsed.execution_failed and (parsed.results_absent or parsed.tool_error_count):
        logger.warning(
            "SARIF run from %s in %s %s; recorded at low confidence",
            parsed.tool_name,
            parsed.artifact.path.name,
            "has no results array, so its findings are unknown"
            if parsed.results_absent
            else f"carries {parsed.tool_error_count} error notification(s) from the tool",
        )
    producer = _shorten(metadata, "producer", parsed.tool_name, _NAME_MAX)
    version = _shorten_version(metadata, parsed.tool_version)
    summary = _note_other_commit(
        metadata, _sarif_summary(parsed, evidence_type), release, parsed.declared_commits
    )
    return NormalizedEvidence(
        evidence_id=_new_evidence_id(
            prefix,
            parsed.tool_name,
            parsed.artifact.integrity_hash,
            release.commit_sha,
            # Only from the second run onward, so a single-run SARIF — every
            # fixture and the overwhelming majority of real files — keeps the
            # id it had before merged files were split per run, and the
            # determinism snapshots do not move.
            *([str(parsed.run_index)] if parsed.run_index else []),
        ),
        evidence_type=evidence_type,
        source=EvidenceSource(name=producer, kind="sarif", version=version),
        producer=producer,
        subject_type=SubjectType.COMMIT,
        subject_ref=release.commit_sha,
        status=status,
        confidence=overall_confidence,
        classification=classification,
        release_id=release.release_id,
        commit_sha=release.commit_sha,
        generated_at=None,
        raw=_raw_ref(parsed.artifact, artifact_root),
        findings_count=dict(parsed.findings_count),
        cve_ids=list(parsed.cve_ids),
        summary=summary,
        metadata=metadata,
    )


def normalize_sbom(
    parsed: ParsedSbom,
    release: ReleaseContext,
    *,
    artifact_root: str | None = None,
) -> NormalizedEvidence:
    # `subject_ref` is the BOM's own `metadata.component`, and when the SBOM was
    # generated by scanning a directory that name IS the absolute path. It
    # reached bundle.json, report.md and summary.html untouched while
    # `raw.artifact_path` beside it was stripped correctly — the same flag, the
    # same run, one field honouring it and one not.
    subject_ref = _strip_root(
        parsed.subject_ref or release.artifact_digest or release.release_id, artifact_root
    )
    metadata: dict[str, Any] = {}
    if parsed.serial_number:
        metadata["serial_number"] = parsed.serial_number
    if parsed.lifecycle_phases:
        metadata["lifecycle_phases"] = list(parsed.lifecycle_phases)
    if parsed.vulnerability_analyses:
        # Carry the CycloneDX inline analyses through as plain dicts so the
        # bundle stays JSON-serialisable and the VEX exporter can consume
        # them without re-parsing the SBOM. Ordered by CVE id for byte
        # stability across runs on the same input.
        metadata["sbom_vex_analyses"] = [
            {
                "cve_id": a.cve_id,
                "state": a.state,
                "justification": a.justification,
                "responses": list(a.responses),
                "detail": a.detail,
            }
            for a in sorted(parsed.vulnerability_analyses, key=lambda x: x.cve_id)
        ]
    if parsed.cisa_minimum_elements:
        # Legacy presence-only keys retained for consumer compatibility.
        # The historical "conformant" name does not establish compliance.
        metadata["cisa_2025_minimum_elements"] = dict(parsed.cisa_minimum_elements)
        metadata["cisa_2025_conformant"] = all(parsed.cisa_minimum_elements.values())
    if parsed.cisa_2026_presence:
        metadata["cisa_2026_presence"] = parsed.cisa_2026_presence
    if parsed.g7_ai_presence:
        metadata["g7_ai_presence"] = parsed.g7_ai_presence
    # CycloneDX 1.6/1.7 evidence-bearing objects, surfaced only when present so
    # a classic dependency SBOM stays byte-identical to pre-1.7 bundles.
    if parsed.ml_model_count or parsed.dataset_count:
        metadata["ml_bom"] = {
            "model_count": parsed.ml_model_count,
            "dataset_count": parsed.dataset_count,
        }
    if parsed.crypto_asset_count:
        metadata["cbom"] = {"cryptographic_asset_count": parsed.crypto_asset_count}
    if parsed.attestation_count:
        metadata["cyclonedx_attestation_count"] = parsed.attestation_count
    # SPDX 3.0 AI / Dataset / Security profile element counts, conditional so
    # an SBOM without those profiles is unaffected.
    if (
        parsed.spdx_ai_package_count
        or parsed.spdx_dataset_count
        or parsed.spdx_security_assessment_count
    ):
        metadata["spdx_profiles"] = {
            "ai_package_count": parsed.spdx_ai_package_count,
            "dataset_count": parsed.spdx_dataset_count,
            "security_assessment_count": parsed.spdx_security_assessment_count,
        }
    subject_ref = _shorten(metadata, "subject_ref", subject_ref, _SUBJECT_MAX)
    spec_version = _shorten_version(metadata, parsed.spec_version)
    listing = f"with {parsed.component_count} components (spec {spec_version})"
    if parsed.is_another_kind:
        status = EvidenceStatus.UNKNOWN
        summary = (
            f"{parsed.format.upper()} document {listing}. It is a VEX, a CBOM or a "
            "declaration and lists no software, so it does not count as an SBOM"
        )
    else:
        status = EvidenceStatus.GENERATED
        summary = f"{parsed.format.upper()} SBOM {listing}"
    return NormalizedEvidence(
        evidence_id=_new_evidence_id(
            "sbom", parsed.artifact.integrity_hash, subject_ref, release.release_id
        ),
        evidence_type=EvidenceType.SBOM,
        source=EvidenceSource(name=parsed.format, kind="sbom", version=spec_version),
        producer=parsed.format,
        subject_type=SubjectType.ARTIFACT,
        subject_ref=subject_ref,
        status=status,
        confidence=ConfidenceLevel.HIGH,
        release_id=release.release_id,
        commit_sha=release.commit_sha,
        generated_at=None,
        raw=_raw_ref(parsed.artifact, artifact_root),
        findings_count={"components": parsed.component_count},
        cve_ids=list(parsed.cve_ids),
        summary=summary,
        metadata=metadata,
    )


def normalize_osv(
    parsed: ParsedOsv,
    release: ReleaseContext,
    *,
    artifact_root: str | None = None,
) -> NormalizedEvidence:
    """Build an ``sca_scan`` evidence from an OSV / OSV-Scanner report.

    OSV is the canonical OSS dependency-vulnerability format. We map it
    to the existing ``sca_scan`` evidence type so it flows through the
    same EPSS/KEV enrichment lane as Trivy/Grype/Snyk findings. The
    ecosystem list is preserved in ``metadata.ecosystems`` so consumers
    can group dependency findings per package manager without re-reading
    the raw report.
    """
    blocking = parsed.findings_count.get("critical", 0) + parsed.findings_count.get("high", 0)
    status = EvidenceStatus.FAILED if blocking > 0 else EvidenceStatus.PASSED
    metadata: dict[str, Any] = {}
    if parsed.ecosystems:
        metadata["ecosystems"] = list(parsed.ecosystems)
    if parsed.package_count:
        metadata["affected_package_count"] = parsed.package_count
    return NormalizedEvidence(
        evidence_id=_new_evidence_id(
            "osv", parsed.tool_name, parsed.artifact.integrity_hash, release.release_id
        ),
        evidence_type=EvidenceType.SCA_SCAN,
        source=EvidenceSource(
            name=parsed.tool_name,
            kind="sca",
            version=_shorten_version(metadata, parsed.tool_version),
        ),
        producer=parsed.tool_name,
        subject_type=SubjectType.ARTIFACT,
        subject_ref=release.artifact_digest or release.release_id,
        status=status,
        confidence=ConfidenceLevel.HIGH,
        classification=EvidenceClassification(
            confidence=ConfidenceLevel.HIGH,
            reason="driver_match",
            driver_name=parsed.tool_name,
        ),
        release_id=release.release_id,
        commit_sha=release.commit_sha,
        generated_at=None,
        raw=_raw_ref(parsed.artifact, artifact_root),
        findings_count=dict(parsed.findings_count),
        cve_ids=list(parsed.cve_ids),
        summary=(
            f"{parsed.tool_name} reported {parsed.total_findings} OSV "
            f"vulnerabilities across {len(parsed.ecosystems)} ecosystem(s)"
        ),
        metadata=metadata,
    )


def normalize_provenance(
    parsed: ParsedProvenance,
    release: ReleaseContext,
    *,
    artifact_root: str | None = None,
) -> NormalizedEvidence:
    """Build an ``artifact_attestation`` evidence from SLSA build provenance.

    Records *how* an artifact was built (builder identity, build type, and the
    in-toto/DSSE/Sigstore envelope it travelled in) without verifying the
    signature. Provenance is descriptive, not pass/fail, so the status is
    GENERATED (the same convention as SBOM evidence).
    """
    subject_ref = (parsed.subject_name or parsed.source_repository or parsed.builder_id)[:500]
    producer = parsed.builder_id[:100]
    metadata: dict[str, Any] = {
        "predicate_type": parsed.predicate_type,
        "builder_id": parsed.builder_id,
        "build_type": parsed.build_type,
        "envelope": parsed.envelope,
    }
    if parsed.invocation_id:
        metadata["invocation_id"] = parsed.invocation_id
    if parsed.source_repository:
        metadata["source_repository"] = parsed.source_repository
    summary = fit(
        f"SLSA provenance ({parsed.predicate_type.rsplit('/', 1)[-1]}) "
        f"built by {producer} via {parsed.build_type}",
        _SUMMARY_MAX,
    )
    summary = _note_other_commit(metadata, summary, release, parsed.source_commits)
    return NormalizedEvidence(
        evidence_id=_new_evidence_id(
            "prov", parsed.artifact.integrity_hash, subject_ref, release.release_id
        ),
        evidence_type=EvidenceType.ARTIFACT_ATTESTATION,
        source=EvidenceSource(name=producer, kind="slsa-provenance"),
        producer=producer,
        subject_type=SubjectType.ARTIFACT,
        subject_ref=subject_ref,
        status=EvidenceStatus.GENERATED,
        confidence=ConfidenceLevel.HIGH,
        release_id=release.release_id,
        commit_sha=release.commit_sha,
        generated_at=None,
        raw=_raw_ref(parsed.artifact, artifact_root),
        findings_count={},
        summary=summary,
        metadata=metadata,
    )


def normalize_vsa(
    parsed: ParsedVsa,
    release: ReleaseContext,
    *,
    artifact_root: str | None = None,
) -> NormalizedEvidence:
    """Build an ``artifact_attestation`` evidence from a SLSA VSA.

    A Verification Summary Attestation records that a verifier evaluated an
    artifact against a policy and the SLSA levels it met. We map the stated
    ``verificationResult`` to the evidence status (PASSED/FAILED) and carry
    the verifier, levels, and policy reference in ``metadata`` so reviewers
    can see *who* verified *what* without re-reading the raw attestation.
    The collector records the stated result; it does not verify the VSA's
    signature (see ``docs/limitations.md``).
    """
    if parsed.verification_result == "PASSED":
        status = EvidenceStatus.PASSED
    elif parsed.verification_result == "FAILED":
        status = EvidenceStatus.FAILED
    else:
        status = EvidenceStatus.UNKNOWN
    # verifier_id and resource_uri are guaranteed present by parse_vsa, which
    # rejects VSAs missing required fields before they ever reach normalize.
    subject_ref = (parsed.subject_name or parsed.resource_uri)[:500]
    producer = parsed.verifier_id[:100]
    metadata: dict[str, Any] = {
        "verification_result": parsed.verification_result,
        "verifier_id": parsed.verifier_id,
        "verified_levels": list(parsed.verified_levels),
        "resource_uri": parsed.resource_uri,
    }
    # Optional since SLSA v1.2 — only recorded when the verifier stated it.
    if parsed.time_verified:
        metadata["time_verified"] = parsed.time_verified
    if parsed.slsa_version:
        metadata["slsa_version"] = parsed.slsa_version
    if parsed.policy_uri:
        metadata["policy_uri"] = parsed.policy_uri
    if parsed.input_attestation_count:
        metadata["input_attestation_count"] = parsed.input_attestation_count
    # SLSA v1.2 Source Track: surface source semantics so a source VSA is
    # distinguishable from a build VSA without re-reading the raw statement.
    if parsed.source_levels:
        metadata["source_levels"] = list(parsed.source_levels)
    if parsed.source_refs:
        metadata["source_refs"] = list(parsed.source_refs)
    return NormalizedEvidence(
        evidence_id=_new_evidence_id(
            "vsa", parsed.artifact.integrity_hash, subject_ref, release.release_id
        ),
        evidence_type=EvidenceType.ARTIFACT_ATTESTATION,
        source=EvidenceSource(
            name=producer,
            kind="slsa-vsa",
            version=_shorten_version(metadata, parsed.slsa_version),
        ),
        producer=producer,
        subject_type=SubjectType.ARTIFACT,
        subject_ref=subject_ref,
        status=status,
        confidence=ConfidenceLevel.HIGH,
        release_id=release.release_id,
        commit_sha=release.commit_sha,
        generated_at=None,
        raw=_raw_ref(parsed.artifact, artifact_root),
        findings_count={},
        summary=fit(
            f"SLSA VSA from {producer}: {parsed.verification_result}; "
            f"levels={', '.join(parsed.verified_levels)}",
            _SUMMARY_MAX,
        ),
        metadata=metadata,
    )


def normalize_release_attestation(
    parsed: ParsedReleaseAttestation,
    release: ReleaseContext,
    *,
    artifact_root: str | None = None,
) -> NormalizedEvidence:
    """Build an ``artifact_attestation`` evidence from an in-toto release
    attestation.

    Records *what was released*: the package URL, the stable package
    identifier when stated, and every asset the attestation binds to a digest.
    A release attestation asserts existence and binding rather than a verdict,
    so the status is GENERATED (the same convention as SBOM and provenance).

    ``producer`` is the attestation *format*, not an organization: the release
    predicate states no issuer, and the only place an identity appears is the
    Sigstore verification material — reading that as authoritative would be
    signature verification, which is out of scope (see ``docs/limitations.md``).
    Recording the format keeps the evidence honest about what was actually read.
    """
    subject_ref = (parsed.subject_name or parsed.purl)[:500]
    producer = "in-toto-release-attestation"
    metadata: dict[str, Any] = {
        "predicate_type": parsed.predicate_type,
        "purl": parsed.purl,
        "envelope": parsed.envelope,
        "asset_count": len(parsed.assets),
        "assets": [{"name": asset.name, "digests": dict(asset.digests)} for asset in parsed.assets],
    }
    # Optional in both predicate versions — only recorded when stated.
    if parsed.package_id:
        metadata["package_id"] = parsed.package_id
    return NormalizedEvidence(
        evidence_id=_new_evidence_id(
            "rel", parsed.artifact.integrity_hash, subject_ref, release.release_id
        ),
        evidence_type=EvidenceType.ARTIFACT_ATTESTATION,
        source=EvidenceSource(name=producer, kind="release-attestation"),
        producer=producer,
        subject_type=SubjectType.RELEASE,
        subject_ref=subject_ref,
        status=EvidenceStatus.GENERATED,
        confidence=ConfidenceLevel.HIGH,
        release_id=release.release_id,
        commit_sha=release.commit_sha,
        generated_at=None,
        raw=_raw_ref(parsed.artifact, artifact_root),
        findings_count={},
        summary=fit(
            f"Release attestation ({parsed.predicate_type.rsplit('/', 1)[-1]}) "
            f"for {parsed.purl} binding {len(parsed.assets)} asset(s)",
            _SUMMARY_MAX,
        ),
        metadata=metadata,
    )


_TRIVY_KIND_SHAPE: dict[str, tuple[EvidenceType, str]] = {
    "sca": (EvidenceType.SCA_SCAN, "sca"),
    "secrets": (EvidenceType.SECRETS_SCAN, "secrets"),
    "iac": (EvidenceType.IAC_SCAN, "iac"),
}


def normalize_trivy_json(
    parsed: ParsedTrivyJson,
    release: ReleaseContext,
    *,
    artifact_root: str | None = None,
) -> list[NormalizedEvidence]:
    """Build one evidence **per finding class** in a native Trivy report.

    This is the only normalizer that returns a list. A single Trivy run
    over a repository routinely produces dependency vulnerabilities,
    secret hits and IaC misconfigurations at once; the SARIF route
    collapses all of them into one evidence type, which makes a Terraform
    misconfiguration indistinguishable from a code vulnerability. Keeping
    them separate is the whole point of reading the native format.

    Each evidence gets its own deterministic id — derived from the report
    hash *and* the class — so re-running the same report is stable and the
    three do not collide.

    Status follows the convention the OSV normalizer set: FAILED when the
    class carries a critical or high finding, PASSED otherwise. The secret
    class is the exception: every entry is a detected secret, so any one
    fails it, and the counts keep Trivy's severity. An empty
    class produces no evidence at all rather than a vacuous PASSED, since
    "Trivy found no secrets" and "Trivy was not asked about secrets" are
    different claims and the report cannot tell them apart.
    """
    subject_ref = (
        parsed.repo_digest or parsed.image_id or release.artifact_digest or release.release_id
    )[:500]
    evidences: list[NormalizedEvidence] = []
    for group in parsed.groups:
        if group.total == 0:
            continue
        evidence_type, source_kind = _TRIVY_KIND_SHAPE[group.kind]
        blocking = group.findings_count.get("critical", 0) + group.findings_count.get("high", 0)
        if evidence_type == EvidenceType.SECRETS_SCAN:
            blocking = group.total
        metadata: dict[str, Any] = {
            "trivy_schema_version": parsed.schema_version,
            "result_class": group.kind,
        }
        # Trivy's `ArtifactName` and per-result `Target` are filesystem paths
        # when it scanned a directory, and they carried the full local path
        # into the bundle even when `--artifact-root` had correctly stripped
        # `raw.artifact_path` beside them. The flag promises the *bundle*
        # records repo-relative paths, so these are held to it too. A value
        # that is not a path under the root — an image reference like
        # `acme/api:1.0`, a remote target — is left exactly as Trivy wrote it.
        if parsed.artifact_name:
            metadata["artifact_name"] = _strip_root(parsed.artifact_name, artifact_root)
        if parsed.artifact_type:
            metadata["artifact_type"] = parsed.artifact_type
        if group.targets:
            metadata["targets"] = [_strip_root(target, artifact_root) for target in group.targets]
        summary = _note_other_commit(
            metadata,
            f"trivy reported {group.total} {group.kind} finding(s) "
            f"across {len(group.targets)} target(s)",
            release,
            [parsed.commit] if parsed.commit else [],
        )
        evidences.append(
            NormalizedEvidence(
                evidence_id=_new_evidence_id(
                    "trivy", parsed.artifact.integrity_hash, group.kind, release.release_id
                ),
                evidence_type=evidence_type,
                source=EvidenceSource(name="trivy", kind=source_kind),
                producer="trivy",
                subject_type=SubjectType.ARTIFACT,
                subject_ref=subject_ref,
                status=EvidenceStatus.FAILED if blocking > 0 else EvidenceStatus.PASSED,
                confidence=ConfidenceLevel.HIGH,
                classification=EvidenceClassification(
                    confidence=ConfidenceLevel.HIGH,
                    reason="driver_match",
                    driver_name="trivy",
                ),
                release_id=release.release_id,
                commit_sha=release.commit_sha,
                generated_at=None,
                raw=_raw_ref(parsed.artifact, artifact_root),
                findings_count=dict(group.findings_count),
                # Only the dependency lane carries CVE ids; secret rule ids
                # and misconfiguration check ids are not CVEs and must not
                # be fed to EPSS/KEV enrichment as if they were.
                cve_ids=list(group.ids) if group.kind == "sca" else [],
                summary=summary,
                metadata=metadata,
            )
        )
    return evidences


def normalize_registry_attestation(
    parsed: ParsedRegistryAttestation,
    release: ReleaseContext,
    *,
    artifact_root: str | None = None,
) -> NormalizedEvidence:
    """Build an ``artifact_attestation`` evidence from a registry attestation.

    Records the *envelope of publication*: which registry served the
    attestation, which kind of trusted publisher it names, and the
    predicate types the bundle carries. A package can hold flawless build
    provenance and still have been uploaded by the wrong identity — the
    registry's own record is the only thing that speaks to that.

    ``producer`` is the registry, because the registry is what asserts
    this. ``publisher_kind`` is carried verbatim in metadata as the open
    string PEP 740 defines it to be. Only the *names* of the publisher
    claims are recorded: their values are publisher-specific and can
    carry repository and workflow detail that does not belong in a bundle
    by default.

    Status is GENERATED — publication is a fact being recorded, not a
    verdict — and the signature is decoded, never verified.
    """
    predicate_types = sorted({statement.predicate_type for statement in parsed.statements})
    subject_name = next(
        (s.subject_name for s in parsed.statements if s.subject_name),
        None,
    )
    subject_ref = (subject_name or release.artifact_digest or release.release_id)[:500]
    metadata: dict[str, Any] = {
        "registry": parsed.registry,
        "predicate_types": predicate_types,
        "attestation_count": len(parsed.statements),
    }
    if parsed.publisher_kind:
        metadata["publisher_kind"] = parsed.publisher_kind
    if parsed.publisher_claim_keys:
        metadata["publisher_claim_keys"] = list(parsed.publisher_claim_keys)
    publisher = f" published by {parsed.publisher_kind}" if parsed.publisher_kind else ""
    summary = fit(
        f"{parsed.registry} registry attestation{publisher}: "
        f"{len(parsed.statements)} attestation(s) carrying "
        f"{len(predicate_types)} predicate type(s)",
        _SUMMARY_MAX,
    )
    summary = _note_other_commit(metadata, summary, release, parsed.source_commits)
    return NormalizedEvidence(
        evidence_id=_new_evidence_id(
            "reg", parsed.artifact.integrity_hash, parsed.registry, release.release_id
        ),
        evidence_type=EvidenceType.ARTIFACT_ATTESTATION,
        source=EvidenceSource(name=parsed.registry, kind="registry-attestation"),
        producer=parsed.registry,
        subject_type=SubjectType.RELEASE,
        subject_ref=subject_ref,
        status=EvidenceStatus.GENERATED,
        confidence=ConfidenceLevel.HIGH,
        release_id=release.release_id,
        commit_sha=release.commit_sha,
        generated_at=None,
        raw=_raw_ref(parsed.artifact, artifact_root),
        findings_count={},
        summary=summary,
        metadata=metadata,
    )


def _intoto_statement_shape(
    parsed: ParsedIntotoStatement,
) -> tuple[EvidenceType, EvidenceStatus, str, str, str]:
    """Return ``(evidence_type, status, source_kind, producer, summary)``.

    Recognized predicates get a real evidence type so they flow through
    the same lanes as natively-parsed evidence: a test-result becomes
    ``test_result``, a vulns scan becomes ``sca_scan`` and reaches the
    EPSS/KEV enrichment. An unknown predicate becomes a
    ``generic_attestation`` marked UNKNOWN — recorded and visible, with
    no verdict invented on its behalf.
    """
    if parsed.predicate_type == SVR_PREDICATE_TYPE:
        producer = (parsed.verifier_id or "in-toto-svr")[:100]
        return (
            EvidenceType.ARTIFACT_ATTESTATION,
            EvidenceStatus.GENERATED,
            "in-toto-svr",
            producer,
            f"SVR from {producer}: {len(parsed.properties)} verified property(ies)",
        )
    if parsed.predicate_type == TEST_RESULT_PREDICATE_TYPE:
        status = {
            "PASSED": EvidenceStatus.PASSED,
            "FAILED": EvidenceStatus.FAILED,
            # The test ran to completion but flagged warnings. Calling that
            # PASSED would hide the warning; calling it FAILED would block a
            # release the attestation never said was broken.
            "WARNED": EvidenceStatus.COMPLETED,
        }.get(parsed.test_result or "", EvidenceStatus.UNKNOWN)
        return (
            EvidenceType.TEST_RESULT,
            status,
            "in-toto-test-result",
            "in-toto-test-result",
            (
                f"in-toto test result {parsed.test_result or 'UNKNOWN'}: "
                f"{parsed.passed_tests} passed, {parsed.warned_tests} warned, "
                f"{parsed.failed_tests} failed"
            ),
        )
    if parsed.predicate_type == VULNS_PREDICATE_TYPE:
        blocking = parsed.findings_count.get("critical", 0) + parsed.findings_count.get("high", 0)
        producer = (parsed.scanner_uri or "in-toto-vulns")[:100]
        return (
            EvidenceType.SCA_SCAN,
            EvidenceStatus.FAILED if blocking > 0 else EvidenceStatus.PASSED,
            "in-toto-vulns",
            producer,
            f"{producer} reported {len(parsed.vuln_ids)} vulnerability(ies)",
        )
    return (
        EvidenceType.GENERIC_ATTESTATION,
        EvidenceStatus.UNKNOWN,
        "in-toto-statement",
        "in-toto-statement",
        f"in-toto Statement with unrecognized predicate {parsed.predicate_type}",
    )


def _normalize_attested_sbom(
    parsed: ParsedIntotoStatement,
    sbom: ParsedSbom,
    release: ReleaseContext,
    *,
    artifact_root: str | None,
) -> NormalizedEvidence:
    """Build the record that the SBOM gets as a file of its own, and say where it came from.

    The Statement around it was decoded, not verified. Its subject is the artifact of the
    record, and the name that the SBOM has for itself goes into the metadata.
    """
    subject = parsed.subjects[0] if parsed.subjects else None
    record = normalize_sbom(
        replace(
            sbom,
            subject_ref=subject.name if subject else sbom.subject_ref,
            # It can be the SBOM of a base image. `vex` would publish what its author says
            # about a vulnerability as a statement about this release.
            vulnerability_analyses=[],
        ),
        release,
        artifact_root=artifact_root,
    )
    metadata: dict[str, Any] = {
        **record.metadata,
        "predicate_type": parsed.predicate_type,
        "envelope": parsed.envelope,
    }
    summary = f"{record.summary}, from an unverified attestation"
    if subject:
        name = record.subject_ref
        metadata["attested_subject"] = {"name": name, "digests": dict(subject.digests)}
        if sbom.subject_ref:
            metadata["sbom_subject"] = _strip_root(sbom.subject_ref, artifact_root)
        others = len(parsed.subjects) - 1
        summary += f" of {name}" + (f" and {others} more" if others else "")
    return record.model_copy(
        update={
            # The record of an SBOM is a summary, and two SBOMs of one artifact can share it.
            "evidence_id": _new_evidence_id(
                "sbom",
                parsed.artifact.integrity_hash,
                record.subject_ref,
                parsed.sbom_digest,
                release.release_id,
            ),
            "source": record.source.model_copy(update={"kind": "in-toto-sbom"}),
            # The file is the envelope, not the SBOM.
            "raw": _raw_ref(parsed.artifact, artifact_root),
            "summary": summary,
            "metadata": metadata,
        }
    )


def normalize_intoto_statement(
    parsed: ParsedIntotoStatement,
    release: ReleaseContext,
    *,
    artifact_root: str | None = None,
    index: int = 0,
) -> NormalizedEvidence:
    """Build evidence from any in-toto Statement without a dedicated parser.

    Recognized predicates (SVR, test-result, vulns) are mapped to their
    natural evidence type. Anything else is preserved as a
    ``generic_attestation`` rather than dropped — the collector records
    that an attestation was supplied and what it claimed to be, and lets
    a human decide what it is worth.

    Confidence is MEDIUM, not HIGH: unlike the dedicated parsers, nothing
    here validated the predicate against its schema. An SBOM has such a parser.
    """
    if parsed.sbom is not None:
        return _normalize_attested_sbom(parsed, parsed.sbom, release, artifact_root=artifact_root)
    evidence_type, status, source_kind, producer, summary = _intoto_statement_shape(parsed)
    subject_ref = (parsed.subject_name or release.artifact_digest or release.release_id)[:500]
    metadata: dict[str, Any] = {
        "predicate_type": parsed.predicate_type,
        "envelope": parsed.envelope,
        "predicate_recognized": parsed.recognized,
    }
    if parsed.verifier_id:
        metadata["verifier_id"] = parsed.verifier_id
    if parsed.properties:
        metadata["properties"] = list(parsed.properties)
    if parsed.time_created:
        metadata["time_created"] = parsed.time_created
    if parsed.test_result:
        metadata["test_result"] = parsed.test_result
        metadata["passed_tests"] = parsed.passed_tests
        metadata["warned_tests"] = parsed.warned_tests
        metadata["failed_tests"] = parsed.failed_tests
    if parsed.test_url:
        metadata["test_url"] = parsed.test_url
    if parsed.scanner_uri:
        metadata["scanner_uri"] = parsed.scanner_uri
    if parsed.scanner_version:
        metadata["scanner_version"] = parsed.scanner_version
    # A JSONL can carry several Statements with the same predicate type, and
    # the file hash, the predicate and the release are then identical for all
    # of them. The position in the file tells them apart. It joins the id only
    # from the second Statement on, so a one-Statement file keeps the id it
    # always had.
    id_parts = [parsed.artifact.integrity_hash, parsed.predicate_type]
    if index:
        id_parts.append(str(index))
    return NormalizedEvidence(
        evidence_id=_new_evidence_id("stmt", *id_parts, release.release_id),
        evidence_type=evidence_type,
        source=EvidenceSource(name=producer, kind=source_kind),
        producer=producer,
        subject_type=SubjectType.ARTIFACT,
        subject_ref=subject_ref,
        status=status,
        confidence=ConfidenceLevel.MEDIUM,
        release_id=release.release_id,
        commit_sha=release.commit_sha,
        generated_at=None,
        raw=_raw_ref(parsed.artifact, artifact_root),
        findings_count=dict(parsed.findings_count),
        cve_ids=list(parsed.vuln_ids),
        summary=fit(summary, _SUMMARY_MAX),
        metadata=metadata,
    )


def normalize_garak(
    parsed: ParsedGarak,
    release: ReleaseContext,
    *,
    artifact_root: str | None = None,
) -> NormalizedEvidence:
    """Build a ``prompt_injection_test_result`` evidence from a garak report.

    Any hit fails the evidence. A report with no hit passes only when it is
    complete; otherwise it is ``invalid``, like an unfinished Inspect run. The
    per-probe rollup travels in ``metadata.probes`` so consumers can decide
    whether a single failing probe should block the release.
    """
    if parsed.total_hits > 0:
        status = EvidenceStatus.FAILED
    elif parsed.incomplete:
        status = EvidenceStatus.INVALID
    else:
        status = EvidenceStatus.PASSED
    metadata: dict[str, Any] = {
        "probes": [
            {"probe": p.probe, "attempts": p.attempts, "hits": p.hits} for p in parsed.probes
        ],
        "total_attempts": parsed.total_attempts,
        "total_hits": parsed.total_hits,
    }
    if parsed.model_id:
        metadata["ai_model_id"] = parsed.model_id
    if parsed.model_provider:
        metadata["ai_model_provider"] = parsed.model_provider
    summary = (
        f"garak ran {parsed.total_attempts} prompt-injection attempts across "
        f"{len(parsed.probes)} probe(s); {parsed.total_hits} hit(s)"
    )
    if parsed.incomplete:
        metadata["incomplete"] = list(parsed.incomplete)
        summary += f"; incomplete report: {'; '.join(parsed.incomplete)}"
    subject_ref = cut(parsed.model_id or release.release_id, _SUBJECT_MAX)
    return NormalizedEvidence(
        evidence_id=_new_evidence_id(
            "garak", parsed.artifact.integrity_hash, subject_ref, release.release_id
        ),
        evidence_type=EvidenceType.PROMPT_INJECTION_TEST_RESULT,
        source=EvidenceSource(
            name="garak",
            kind="ai-eval",
            version=_shorten_version(metadata, parsed.tool_version),
        ),
        producer="garak",
        subject_type=SubjectType.AI_MODEL,
        subject_ref=subject_ref,
        status=status,
        confidence=ConfidenceLevel.LOW if parsed.incomplete else ConfidenceLevel.HIGH,
        release_id=release.release_id,
        commit_sha=release.commit_sha,
        generated_at=None,
        raw=_raw_ref(parsed.artifact, artifact_root),
        findings_count=dict(parsed.findings_count),
        summary=fit(summary, _SUMMARY_MAX),
        metadata=metadata,
    )


def normalize_lm_eval(
    parsed: ParsedLmEval,
    release: ReleaseContext,
    *,
    artifact_root: str | None = None,
) -> NormalizedEvidence:
    """Build an ``ai_safety_eval`` evidence from an lm-eval-harness report."""
    metadata: dict[str, Any] = {
        "tasks": [{"task": t.task, "metrics": dict(t.metrics)} for t in parsed.tasks],
        "total_tasks": parsed.total_tasks,
    }
    if parsed.model_id:
        metadata["ai_model_id"] = parsed.model_id
    subject_ref = cut(parsed.model_id or release.release_id, _SUBJECT_MAX)
    return NormalizedEvidence(
        evidence_id=_new_evidence_id(
            "lmeval", parsed.artifact.integrity_hash, subject_ref, release.release_id
        ),
        evidence_type=EvidenceType.AI_SAFETY_EVAL,
        source=EvidenceSource(
            name="lm-eval-harness",
            kind="ai-eval",
            version=_shorten_version(metadata, parsed.tool_version),
        ),
        producer="lm-eval-harness",
        subject_type=SubjectType.AI_MODEL,
        subject_ref=subject_ref,
        status=EvidenceStatus.GENERATED,
        confidence=ConfidenceLevel.HIGH,
        release_id=release.release_id,
        commit_sha=release.commit_sha,
        generated_at=None,
        raw=_raw_ref(parsed.artifact, artifact_root),
        findings_count=dict(parsed.findings_count),
        summary=fit(
            f"lm-eval-harness covered {parsed.total_tasks} task(s) on "
            f"{parsed.model_id or 'unknown model'}",
            _SUMMARY_MAX,
        ),
        metadata=metadata,
    )


def normalize_inspect_eval(
    parsed: ParsedInspectEval,
    release: ReleaseContext,
    *,
    artifact_root: str | None = None,
) -> NormalizedEvidence:
    """Build an ``ai_safety_eval`` evidence from an Inspect eval log.

    Only a run with ``status: success`` is ``generated``. An errored,
    cancelled or unfinished run is ``invalid``: the file is kept for the
    reviewer, but it does not satisfy a control that asks for an evaluation.
    """
    metadata: dict[str, Any] = {
        "inspect_task": parsed.task,
        "ai_model_id": parsed.model,
        "eval_status": parsed.status,
        "metrics": dict(parsed.metrics),
    }
    if parsed.headline:
        metadata["inspect_headline"] = dict(parsed.headline)
    if parsed.total_samples is not None:
        metadata["total_samples"] = parsed.total_samples
    if parsed.completed_samples is not None:
        metadata["completed_samples"] = parsed.completed_samples
    succeeded = parsed.status == "success"
    task = parsed.task if len(parsed.task) <= 200 else parsed.task[:200] + "..."
    return NormalizedEvidence(
        evidence_id=_new_evidence_id(
            "inspect", parsed.artifact.integrity_hash, parsed.model[:500], release.release_id
        ),
        evidence_type=EvidenceType.AI_SAFETY_EVAL,
        source=EvidenceSource(name="inspect", kind="ai-eval"),
        producer="inspect",
        subject_type=SubjectType.AI_MODEL,
        subject_ref=parsed.model[:500],
        status=EvidenceStatus.GENERATED if succeeded else EvidenceStatus.INVALID,
        confidence=ConfidenceLevel.HIGH if succeeded else ConfidenceLevel.LOW,
        release_id=release.release_id,
        commit_sha=release.commit_sha,
        generated_at=None,
        raw=_raw_ref(parsed.artifact, artifact_root),
        findings_count={},
        summary=(
            f"Inspect task {task}: {len(parsed.metrics)} metric(s)"
            if succeeded
            else f"Inspect task {task} did not finish (status {parsed.status})"
        ),
        metadata=metadata,
    )


def normalize_promptfoo(
    parsed: ParsedPromptfoo,
    release: ReleaseContext,
    *,
    artifact_root: str | None = None,
) -> NormalizedEvidence:
    """Build an ``ai_safety_eval`` evidence from promptfoo eval output.

    promptfoo decides pass or fail per test, so the evidence carries it: any
    failed or errored test makes it ``failed``, and a run in which no test
    produced a verdict (every row errored, or none ran) is ``invalid``. So is
    a run whose tests all passed without a single graded assertion: promptfoo
    passes a test that has no assertion ("No assertions"), so that run
    checked nothing and must not satisfy the control either.
    """
    graded = parsed.successes + parsed.failures
    asserted = parsed.assertions_passed + parsed.assertions_failed
    if graded == 0:
        status = EvidenceStatus.INVALID
    elif parsed.failures or parsed.errors:
        status = EvidenceStatus.FAILED
    elif asserted == 0:
        status = EvidenceStatus.INVALID
    else:
        status = EvidenceStatus.PASSED
    valid = status != EvidenceStatus.INVALID
    unasserted = graded > 0 and not valid
    metadata: dict[str, Any] = {
        "tests_passed": parsed.successes,
        "tests_failed": parsed.failures,
        "tests_errored": parsed.errors,
        "rows": parsed.rows,
        "assertions_passed": parsed.assertions_passed,
        "assertions_failed": parsed.assertions_failed,
        "failed_assertion_types": dict(parsed.failed_assertion_types),
    }
    if parsed.eval_id:
        metadata["eval_id"] = parsed.eval_id
    subject_ref = cut(parsed.eval_id or release.release_id, _SUBJECT_MAX)
    return NormalizedEvidence(
        evidence_id=_new_evidence_id(
            "promptfoo", parsed.artifact.integrity_hash, subject_ref, release.release_id
        ),
        evidence_type=EvidenceType.AI_SAFETY_EVAL,
        source=EvidenceSource(name="promptfoo", kind="ai-eval"),
        producer="promptfoo",
        subject_type=SubjectType.AI_MODEL,
        subject_ref=subject_ref,
        status=status,
        confidence=ConfidenceLevel.HIGH if valid else ConfidenceLevel.LOW,
        release_id=release.release_id,
        commit_sha=release.commit_sha,
        generated_at=None,
        raw=_raw_ref(parsed.artifact, artifact_root),
        findings_count={"failed": parsed.failures, "errors": parsed.errors},
        summary=(
            f"promptfoo: {parsed.successes} passed, {parsed.failures} failed, "
            f"{parsed.errors} errored" + ("; no assertions were graded" if unasserted else "")
        ),
        metadata=metadata,
    )


def normalize_model_card(
    parsed: ParsedModelCard,
    release: ReleaseContext,
    *,
    artifact_root: str | None = None,
) -> NormalizedEvidence:
    """Build a ``model_card`` evidence from an HF / Google MCT model card."""
    metadata: dict[str, Any] = {"shape": parsed.shape}
    if parsed.model_id:
        metadata["ai_model_id"] = parsed.model_id
    if parsed.license:
        metadata["license"] = parsed.license
    if parsed.datasets:
        metadata["datasets"] = list(parsed.datasets)
    if parsed.metrics:
        metadata["metrics"] = dict(parsed.metrics)
    if parsed.intended_use:
        metadata["intended_use"] = parsed.intended_use
    subject_ref = cut(parsed.model_id or release.release_id, _SUBJECT_MAX)
    return NormalizedEvidence(
        evidence_id=_new_evidence_id(
            "modelcard", parsed.artifact.integrity_hash, subject_ref, release.release_id
        ),
        evidence_type=EvidenceType.MODEL_CARD,
        source=EvidenceSource(name=parsed.shape, kind="model-card"),
        producer=parsed.shape,
        subject_type=SubjectType.AI_MODEL,
        subject_ref=subject_ref,
        status=EvidenceStatus.GENERATED,
        confidence=ConfidenceLevel.HIGH,
        release_id=release.release_id,
        commit_sha=release.commit_sha,
        generated_at=None,
        raw=_raw_ref(parsed.artifact, artifact_root),
        findings_count={},
        summary=fit(
            f"Model card ({parsed.shape}) for {parsed.model_id or 'unknown model'}", _SUMMARY_MAX
        ),
        metadata=metadata,
    )


def normalize_croissant(
    parsed: ParsedCroissant,
    release: ReleaseContext,
    *,
    artifact_root: str | None = None,
) -> NormalizedEvidence:
    """Build ``ai_training_data_lineage`` evidence from Croissant dataset metadata."""
    metadata: dict[str, Any] = {
        "croissant_version": parsed.croissant_version,
        "licenses": list(parsed.licenses),
        "provenance": list(parsed.provenance),
        "usage_policy": parsed.has_usage_policy,
        "record_sets": parsed.record_set_count,
        "distribution_files": parsed.distribution_count,
        "distribution_files_with_sha256": parsed.distribution_with_sha256,
    }
    if parsed.name:
        metadata["dataset_name"] = parsed.name
    if parsed.dataset_version:
        metadata["dataset_version"] = parsed.dataset_version
    if parsed.date_published:
        metadata["date_published"] = parsed.date_published
    # Hub metadata is untrusted: a long URL or name shortens the display fields
    # (500 and 1000 characters in the model) instead of costing the evidence.
    # The full values stay in metadata.
    subject_ref = (parsed.url or parsed.name or release.release_id)[:500]
    shown_name = parsed.name or "unnamed"
    if len(shown_name) > 200:
        shown_name = shown_name[:200] + "..."
    # A placeholder license ("unknown" on hubs, SPDX's NOASSERTION and NONE)
    # says no license is known, so it stays in metadata but names none. "other"
    # does count: hubs use it for a real custom license.
    names_license = any(
        text.lower() not in {"unknown", "noassertion", "none"} for text in parsed.licenses
    )
    return NormalizedEvidence(
        evidence_id=_new_evidence_id(
            "croissant", parsed.artifact.integrity_hash, subject_ref, release.release_id
        ),
        evidence_type=EvidenceType.AI_TRAINING_DATA_LINEAGE,
        source=EvidenceSource(name="croissant", kind="dataset-metadata"),
        producer="croissant",
        subject_type=SubjectType.AI_DATASET,
        subject_ref=subject_ref,
        status=EvidenceStatus.GENERATED,
        # Name and license are what a lineage review starts from; without them
        # the file proves a dataset exists more than where it came from.
        confidence=(
            ConfidenceLevel.HIGH if parsed.name and names_license else ConfidenceLevel.MEDIUM
        ),
        release_id=release.release_id,
        commit_sha=release.commit_sha,
        generated_at=None,
        raw=_raw_ref(parsed.artifact, artifact_root),
        findings_count={},
        summary=f"Croissant {parsed.croissant_version[:20]} metadata for dataset {shown_name}",
        metadata=metadata,
    )


def normalize_zap(
    parsed: ParsedZap,
    release: ReleaseContext,
    *,
    artifact_root: str | None = None,
) -> NormalizedEvidence:
    """Build a `dast_scan` evidence from an OWASP ZAP JSON report."""
    blocking = parsed.findings_count.get("critical", 0) + parsed.findings_count.get("high", 0)
    status = EvidenceStatus.FAILED if blocking > 0 else EvidenceStatus.PASSED
    primary_target = parsed.target_urls[0] if parsed.target_urls else release.release_id
    metadata: dict[str, Any] = {"targets": parsed.target_urls}
    producer = _shorten(metadata, "producer", parsed.tool_name, _NAME_MAX)
    version = _shorten_version(metadata, parsed.tool_version)
    return NormalizedEvidence(
        evidence_id=_new_evidence_id(
            "dast", parsed.tool_name, parsed.artifact.integrity_hash, primary_target
        ),
        evidence_type=EvidenceType.DAST_SCAN,
        source=EvidenceSource(name=producer, kind="dast", version=version),
        producer=producer,
        subject_type=SubjectType.APPLICATION,
        subject_ref=cut(primary_target, _SUBJECT_MAX),
        status=status,
        confidence=ConfidenceLevel.HIGH,
        release_id=release.release_id,
        commit_sha=release.commit_sha,
        generated_at=None,
        raw=_raw_ref(parsed.artifact, artifact_root),
        findings_count=dict(parsed.findings_count),
        summary=(
            f"{producer} DAST reported {parsed.total_findings} findings "
            f"across {len(parsed.target_urls) or 1} target(s); "
            f"high/critical={blocking}"
        ),
        metadata=metadata,
    )


def normalize_junit(
    parsed: ParsedJUnit,
    release: ReleaseContext,
    *,
    artifact_root: str | None = None,
) -> NormalizedEvidence:
    failed = parsed.failures + parsed.errors
    executed = parsed.total - parsed.skipped
    if failed:
        status = EvidenceStatus.FAILED
    elif executed <= 0:
        # Zero failures out of zero tests is not a passing test run, and it
        # used to be recorded as `passed` at HIGH confidence — satisfying the
        # test-result control outright. The realistic trigger is not a hostile
        # file: a test job whose glob matched nothing, a build that failed
        # before the suite ran, a runner that wrote an empty report. All of
        # those produce a release certified as tested on the strength of a
        # suite that never executed, which is the failure mode this tool
        # exists to make impossible.
        #
        # `invalid` is the enum's documented value for "present but does not
        # demonstrate what it claims", and the control engine does not count
        # it as satisfying, so the control comes out MISSING with the file
        # still visible in the bundle for the auditor.
        status = EvidenceStatus.INVALID
    else:
        status = EvidenceStatus.PASSED
    metadata: dict[str, Any] = {}
    if parsed.unreadable_counts:
        metadata["unreadable_count_attributes"] = list(parsed.unreadable_counts)
        logger.warning(
            "JUnit file %s has count attributes that are not whole numbers (%s); "
            "the test cases decided those counts and the record is at low confidence",
            parsed.artifact.path.name,
            ", ".join(parsed.unreadable_counts),
        )
    return NormalizedEvidence(
        evidence_id=_new_evidence_id(
            "test",
            parsed.suite_name or "junit",
            parsed.artifact.integrity_hash,
            release.commit_sha,
        ),
        evidence_type=EvidenceType.TEST_RESULT,
        source=EvidenceSource(name="junit", kind="junit-xml"),
        producer=_shorten(metadata, "producer", parsed.suite_name or "junit", _NAME_MAX),
        subject_type=SubjectType.COMMIT,
        subject_ref=release.commit_sha,
        status=status,
        confidence=ConfidenceLevel.LOW if parsed.unreadable_counts else ConfidenceLevel.HIGH,
        release_id=release.release_id,
        commit_sha=release.commit_sha,
        generated_at=None,
        raw=_raw_ref(parsed.artifact, artifact_root),
        metadata=metadata,
        findings_count={
            "total": parsed.total,
            "failures": parsed.failures,
            "errors": parsed.errors,
            "skipped": parsed.skipped,
        },
        summary=(
            f"{parsed.total} tests reported, {executed} executed, "
            f"{parsed.failures} failures, {parsed.errors} errors, "
            f"{parsed.skipped} skipped, duration {parsed.time_seconds:.2f}s"
            + (" — no test actually ran, so this proves nothing" if executed <= 0 else "")
        ),
    )


def normalize_attestation(
    parsed: ParsedAttestation,
    release: ReleaseContext,
    *,
    artifact_root: str | None = None,
) -> NormalizedEvidence:
    metadata: dict[str, Any] = dict(parsed.metadata)
    producer = _shorten(metadata, "producer", parsed.producer, _NAME_MAX)
    subject_ref = _shorten(metadata, "subject_ref", parsed.subject_ref, _SUBJECT_MAX)
    summary = parsed.summary
    if summary is not None:
        summary = _shorten(metadata, "summary", summary, _SUMMARY_MAX, by=fit)
    return NormalizedEvidence(
        evidence_id=_new_evidence_id(
            "att",
            str(parsed.evidence_type),
            parsed.artifact.integrity_hash,
            parsed.subject_ref,
        ),
        evidence_type=parsed.evidence_type,
        source=EvidenceSource(name="manual-attestation", kind="attestation"),
        producer=producer,
        subject_type=parsed.subject_type,
        subject_ref=subject_ref,
        status=parsed.status,
        confidence=parsed.confidence,
        release_id=release.release_id,
        commit_sha=release.commit_sha,
        generated_at=parsed.generated_at,
        raw=_raw_ref(parsed.artifact, artifact_root),
        summary=summary,
        metadata=metadata,
        manual=True,
    )


def _release_commit_match(release: ReleaseContext, *shas: object) -> bool | None:
    """Whether any of ``shas`` names the release commit; ``None`` if none is given.

    The release context may name the commit by an abbreviated SHA while the
    platform reports the full one, so one being a prefix of the other (seven
    characters at least, as git abbreviates) counts as the same commit.
    """
    given = [s.strip().lower() for s in shas if isinstance(s, str) and s.strip()]
    if not given:
        return None
    wanted = release.commit_sha.lower()
    for sha in given:
        shorter, longer = sorted((sha, wanted), key=len)
        if len(shorter) >= 7 and longer.startswith(shorter):
            return True
    return False


def normalize_pr_metadata(
    payload: dict[str, Any],
    release: ReleaseContext,
) -> NormalizedEvidence:
    """Normalize a GitHub PR metadata payload collected by the GitHub adapter.

    Expected keys (see `collectors.github`): `number`, `reviewers_required`,
    `reviewers_approved`, `last_approval_after_last_commit`, `html_url`,
    `merged`, `base`, `head`, `title`, `author`. Optional: `head_sha`,
    `merge_commit_sha`, `squash_commit_sha`, `stale_approvals`,
    `changes_requested`, `ineligible_approvals`, `unverified_approvals`.

    When the approvals that nobody could check would decide, the status is
    UNKNOWN, which meets no control.

    ``metadata.release_commit_match`` records whether the PR head or its
    merge commit is the release commit (``None`` when no SHA was reported).
    It does not change the verdict: a release is usually a later commit that
    contains the merge, which equality cannot tell apart from an unrelated
    PR, so a mismatch is stated in the summary rather than failed.
    """
    approved = int(payload.get("reviewers_approved", 0))
    required = int(payload.get("reviewers_required", 1))
    after_last_commit = bool(payload.get("last_approval_after_last_commit", False))
    # Optional, additive fields from the GitHub collector: approvals given on
    # an older commit, and reviewers whose current decision is a change request.
    stale_approvals = int(payload.get("stale_approvals", 0) or 0)
    changes_requested = int(payload.get("changes_requested", 0) or 0)
    # Approvals that ``reviewers_approved`` leaves out: the author cannot write to the
    # repository, or nobody could tell.
    ineligible = int(payload.get("ineligible_approvals", 0) or 0)
    unverified = int(payload.get("unverified_approvals", 0) or 0)
    status: EvidenceStatus
    if approved >= required and after_last_commit and changes_requested == 0:
        status = EvidenceStatus.PASSED
    elif unverified and approved + unverified >= required and changes_requested == 0:
        status = EvidenceStatus.UNKNOWN
    elif approved or stale_approvals or changes_requested or ineligible or unverified:
        status = EvidenceStatus.FAILED
    else:
        status = EvidenceStatus.MISSING
    match = _release_commit_match(
        release,
        payload.get("head_sha"),
        payload.get("merge_commit_sha"),
        payload.get("squash_commit_sha"),
    )
    binding = (
        f"; head/merge commit is not the release commit {release.commit_sha}"
        if match is False
        else ""
    )
    left_out = ""
    if ineligible:
        left_out += (
            f"; not counted: {ineligible} approval(s) by accounts "
            "that cannot write to the repository now"
        )
    if unverified:
        left_out += (
            f"; not counted: {unverified} approval(s) by accounts whose write access is not known"
        )
    subject_ref = f"PR-{payload.get('number', '?')}"
    pr_digest_key = f"{payload.get('number', '?')}|{payload.get('html_url', '')}"
    collected_at = payload.get("collected_at")
    if isinstance(collected_at, str):
        try:
            collected_at_dt = datetime.fromisoformat(collected_at.replace("Z", "+00:00"))
        except ValueError:
            collected_at_dt = datetime.now(tz=UTC)
    elif isinstance(collected_at, datetime):
        collected_at_dt = collected_at
    else:
        collected_at_dt = datetime.now(tz=UTC)
    return NormalizedEvidence(
        evidence_id=_new_evidence_id("cr", pr_digest_key, release.commit_sha),
        evidence_type=EvidenceType.CODE_REVIEW,
        source=EvidenceSource(name="github", kind="scm", uri=payload.get("html_url")),
        producer="github-pull-request",
        subject_type=SubjectType.PULL_REQUEST,
        subject_ref=subject_ref,
        status=status,
        confidence=ConfidenceLevel.HIGH,
        release_id=release.release_id,
        commit_sha=release.commit_sha,
        generated_at=None,
        collected_at=collected_at_dt,
        summary=(
            f"PR {subject_ref}: {approved}/{required} approvals, "
            f"last_approval_after_last_commit={after_last_commit}{left_out}{binding}"
        ),
        metadata={**payload, "release_commit_match": match},
    )


def normalize_workflow_run(
    payload: dict[str, Any],
    release: ReleaseContext,
) -> NormalizedEvidence:
    """Normalize a GitHub Actions workflow run payload.

    Only ``success`` is a pass. GitHub reports ``conclusion: null`` while a run
    is queued or in progress, and ``skipped``, ``neutral``, ``action_required``
    and ``stale`` say the checks did not pass either; those, and any value
    this code does not know, become UNKNOWN, which no control counts as
    satisfying. They used to become COMPLETED, which does count, so a run that
    had not finished met "status checks pass".

    A run is evidence for the commit it ran on. When its ``head_sha`` is not
    the release commit the run says nothing about this release, whatever its
    conclusion, so it is UNKNOWN and the summary names both commits; it used
    to be PASSED and stamped with the release commit. The comparison is kept
    in ``metadata.release_commit_match`` (``None`` when no SHA was reported).
    """
    # `or ""` because the key is present with a null value while the run is
    # unfinished; `str(None)` would read as the conclusion "none".
    conclusion = str(payload.get("conclusion") or "").lower()
    if conclusion == "success":
        status = EvidenceStatus.PASSED
    elif conclusion in {"failure", "timed_out", "cancelled", "startup_failure"}:
        status = EvidenceStatus.FAILED
    else:
        status = EvidenceStatus.UNKNOWN
    match = _release_commit_match(release, payload.get("head_sha"))
    if match is False:
        status = EvidenceStatus.UNKNOWN
        outcome = (
            f"ran on commit {payload.get('head_sha')}, not the release commit "
            f"{release.commit_sha} (conclusion {conclusion or 'none'}); "
            "it is not evidence for this release"
        )
    elif status is EvidenceStatus.UNKNOWN:
        run_state = str(payload.get("status") or "").lower()
        detail = conclusion or (
            f"no conclusion, status {run_state}" if run_state else "no conclusion"
        )
        outcome = f"did not conclude with success ({detail})"
    else:
        outcome = f"ended with {conclusion}"
    # A workflow is named by its author; the full name stays in metadata.
    workflow_name = payload.get("workflow_name")
    return NormalizedEvidence(
        evidence_id=_new_evidence_id(
            "wf",
            str(payload.get("run_id", "unknown")),
            str(payload.get("workflow_name", "")),
            release.commit_sha,
        ),
        evidence_type=EvidenceType.WORKFLOW_RUN,
        source=EvidenceSource(
            name="github-actions",
            kind="ci",
            uri=payload.get("html_url"),
            version=None if workflow_name is None else cut(str(workflow_name), _VERSION_MAX),
        ),
        producer="github-actions",
        subject_type=SubjectType.WORKFLOW_RUN,
        subject_ref=str(payload.get("run_id", "unknown")),
        status=status,
        confidence=ConfidenceLevel.HIGH,
        release_id=release.release_id,
        commit_sha=release.commit_sha,
        generated_at=None,
        summary=fit(
            f"workflow {workflow_name} run {payload.get('run_id')} {outcome}", _SUMMARY_MAX
        ),
        metadata={**payload, "release_commit_match": match},
    )


_GITLAB_SCAN_TYPES: dict[str, tuple[EvidenceType, str]] = {
    "sast": (EvidenceType.SAST_SCAN, "sast"),
    "secret_detection": (EvidenceType.SECRETS_SCAN, "secrets"),
    "dependency_scanning": (EvidenceType.SCA_SCAN, "sca"),
    "container_scanning": (EvidenceType.SCA_SCAN, "sca"),
    "dast": (EvidenceType.DAST_SCAN, "dast"),
}


def _gitlab_status(
    parsed: ParsedGitLabSecurityReport, evidence_type: EvidenceType
) -> EvidenceStatus:
    """Status of one GitLab scan, read the way the SARIF and Trivy routes read theirs.

    A scan whose ``scan.status`` is ``failure`` did not complete, so it is
    ``invalid`` and cannot satisfy a control. In a secrets scan every
    vulnerability is a detected secret, so any one fails it; the counts keep
    the severity GitLab reported. Otherwise a critical or high finding fails.
    """
    if parsed.scan_failed:
        return EvidenceStatus.INVALID
    if evidence_type == EvidenceType.SECRETS_SCAN and parsed.total_findings > 0:
        return EvidenceStatus.FAILED
    blocking = parsed.findings_count.get("critical", 0) + parsed.findings_count.get("high", 0)
    return EvidenceStatus.FAILED if blocking > 0 else EvidenceStatus.PASSED


def _gitlab_doubts(parsed: ParsedGitLabSecurityReport) -> list[str]:
    """What makes a GitLab report a weak reading, one phrase each."""
    doubts: list[str] = []
    if parsed.skipped_entries:
        doubts.append(
            f"has {parsed.skipped_entries} vulnerability entries that are not objects; "
            "they were not counted"
        )
    if parsed.scan_status not in SCAN_STATUSES:
        shown = "missing" if parsed.scan_status is None else repr(parsed.scan_status)
        doubts.append(f"has scan.status {shown}, where schema 15 allows success or failure")
    return doubts


def _gitlab_summary(parsed: ParsedGitLabSecurityReport, evidence_type: EvidenceType) -> str:
    who = f"GitLab {parsed.scan_type} ({cut(parsed.scanner_id, _NAME_MAX)})"
    if parsed.scan_failed:
        return (
            f"{who} reported that its scan did not complete (scan.status=failure), "
            "so this file does not show that a scan ran"
        )
    blocking = parsed.findings_count.get("critical", 0) + parsed.findings_count.get("high", 0)
    summary = f"{who} reported {parsed.total_findings} findings (high/critical={blocking})"
    if evidence_type == EvidenceType.SECRETS_SCAN and parsed.total_findings > 0 and blocking == 0:
        summary += "; any finding fails a secrets scan"
    return summary


def normalize_gitlab_security_report(
    parsed: ParsedGitLabSecurityReport,
    release: ReleaseContext,
    *,
    artifact_root: str | None = None,
) -> NormalizedEvidence:
    """Build one scan evidence from a GitLab Security Report.

    SAST and secret detection describe the source tree, so their subject is
    the release commit, as for SARIF. Dependency, container and DAST scans
    describe what was built or deployed, so their subject is the artifact,
    as for OSV and ZAP. The scanned image is kept in metadata when the
    report names one.
    """
    evidence_type, source_kind = _GITLAB_SCAN_TYPES[parsed.scan_type]
    # The schema has no type for this scan: the IaC template of GitLab runs KICS, and
    # its report is of type `sast`.
    if parsed.scan_type == "sast" and _driver_matches(parsed.scanner_id, _IAC_TOOLS):
        evidence_type, source_kind = EvidenceType.IAC_SCAN, "iac"
    on_commit = parsed.scan_type in {"sast", "secret_detection"}
    metadata: dict[str, Any] = {
        "gitlab_report_version": parsed.report_version,
        "gitlab_scan_type": parsed.scan_type,
        "gitlab_scan_status": parsed.scan_status,
        "gitlab_analyzer": {"id": parsed.analyzer_id, "version": parsed.analyzer_version},
    }
    if parsed.image:
        metadata["image"] = parsed.image
    doubtful = _gitlab_doubts(parsed)
    if parsed.skipped_entries:
        metadata["gitlab_skipped_entries"] = parsed.skipped_entries
    for doubt in doubtful:
        logger.warning(
            "GitLab %s report %s %s; recorded at low confidence",
            parsed.scan_type,
            parsed.artifact.path.name,
            doubt,
        )
    producer = _shorten(metadata, "producer", parsed.scanner_id, _NAME_MAX)
    version = _shorten_version(metadata, parsed.scanner_version)
    return NormalizedEvidence(
        evidence_id=_new_evidence_id(
            "gitlab", parsed.artifact.integrity_hash, parsed.scan_type, release.release_id
        ),
        evidence_type=evidence_type,
        source=EvidenceSource(name=producer, kind=source_kind, version=version),
        producer=producer,
        subject_type=SubjectType.COMMIT if on_commit else SubjectType.ARTIFACT,
        subject_ref=release.commit_sha
        if on_commit
        else (release.artifact_digest or release.release_id),
        status=_gitlab_status(parsed, evidence_type),
        confidence=ConfidenceLevel.LOW if parsed.scan_failed or doubtful else ConfidenceLevel.HIGH,
        classification=EvidenceClassification(
            confidence=ConfidenceLevel.HIGH,
            reason="driver_match",
            driver_name=cut(parsed.scanner_id, _DRIVER_NAME_MAX),
        ),
        release_id=release.release_id,
        commit_sha=release.commit_sha,
        generated_at=None,
        raw=_raw_ref(parsed.artifact, artifact_root),
        findings_count=dict(parsed.findings_count),
        cve_ids=list(parsed.cve_ids),
        summary=_gitlab_summary(parsed, evidence_type),
        metadata=metadata,
    )
