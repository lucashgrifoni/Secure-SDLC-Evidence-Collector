"""End-to-end orchestration for the Evidence Collector.

Responsibilities:
1. drive the collectors (local + optional GitHub) to assemble evidence,
2. invoke the control engine and scoring to build the evaluation,
3. assemble the final `EvidenceBundle`,
4. export it to JSON/Markdown/HTML.

This module is the single place where all layers are wired together; the
CLI and (future) API are thin facades over these functions.
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from evidence_collector.application.profiles import (
    CraReportingContext,
    ReleaseProfile,
    apply_profile,
)
from evidence_collector.application.strict_inputs import (
    UnusedInputs,
    UnusedInputsError,
    made_for_another_commit,
)
from evidence_collector.collectors.local import (
    LocalArtifactCollector,
    LocalCollectionReport,
)
from evidence_collector.controls import catalog_with_provenance, evaluate_controls
from evidence_collector.domain.enums import ReleaseStatus
from evidence_collector.domain.models import (
    Application,
    CollectionError,
    ControlDefinition,
    EvidenceBundle,
    EvidenceException,
    NormalizedEvidence,
    ReleaseContext,
    Summary,
)
from evidence_collector.exporters import ensure_directory, export_report_set
from evidence_collector.scoring import (
    RiskMode,
    RiskThresholds,
    apply_risk_mode,
    build_summary,
)


@dataclass
class BundleBuildResult:
    bundle: EvidenceBundle
    json_path: Path | None = None
    markdown_path: Path | None = None
    html_path: Path | None = None
    collection_report: LocalCollectionReport | None = None
    controls_used: list[ControlDefinition] = field(default_factory=list)
    unused_inputs: UnusedInputs = field(default_factory=UnusedInputs)


_BUNDLE_ID_ALLOWED = re.compile(r"[^a-z0-9._-]+")


# `--application` takes 200 characters and `--release-id` 100, while the id
# is capped at 200. These caps keep "bundle-YYYYMMDD-<app>-<release>-<8 hex>"
# at 166 characters at most; the random suffix keeps the id unique.
_APPLICATION_SLUG_MAX = 80
_RELEASE_SLUG_MAX = 60


def _slug(value: str, limit: int) -> str:
    """Reduce a free-form name to something safe to paste into an identifier."""
    slug = _BUNDLE_ID_ALLOWED.sub("-", value.strip().lower()).strip("-")
    return slug[:limit].rstrip("-") or "unnamed"


def _default_bundle_id(application: Application, release: ReleaseContext, now: datetime) -> str:
    """Build the bundle id from the release context.

    Both `--application` and `--release-id` are free-form scalars: the models
    cap their length and validate nothing else. They used to be interpolated
    raw, so a newline in either produced an *identifier containing a line
    break*, which is malformed wherever it lands — and in `report.md` it landed
    at the top level of the document and could forge a `## Verdict` section.
    The report escapes it now as well; an id is the wrong place to carry
    arbitrary text either way, so it is reduced to a slug at the source.
    """
    today = now.strftime("%Y%m%d")
    application_slug = _slug(application.name, _APPLICATION_SLUG_MAX)
    release_slug = _slug(release.release_id, _RELEASE_SLUG_MAX)
    return f"bundle-{today}-{application_slug}-{release_slug}-{uuid.uuid4().hex[:8]}"


def _release_anchor_drift(
    release: ReleaseContext, evidence: list[NormalizedEvidence]
) -> list[CollectionError]:
    """Report evidence anchored to a release other than the one being asserted.

    Every normalizer stamps ``release_id`` and ``commit_sha`` on each record —
    the domain calls them the anchor, and both fields are required. Nothing
    ever read them back. ``evaluate`` therefore accepted an evidence file
    collected for one commit and certified a completely different release with
    it: verdict `ready`, exit 0, no warning, and `statement` then signed that
    false binding into an in-toto predicate.

    ``run`` was never exposed — it builds the collector and the bundle from the
    same context object — but the two-step ``collect`` → ``evaluate`` split is
    a documented, first-class CLI flow, so the check has to live in the tool.

    Not a hard refusal: carrying part of an evidence set forward is a plausible
    operator intent. It is recorded where it survives (bundle, report, HTML)
    and the verdict is degraded, so the discrepancy cannot be missed.
    """
    expected = (release.release_id, release.commit_sha)
    counts: dict[tuple[str, str], int] = {}
    for record in evidence:
        anchor = (record.release_id, record.commit_sha)
        if anchor != expected:
            counts[anchor] = counts.get(anchor, 0) + 1
    return [
        CollectionError(
            path=f"evidence[{release_id}@{commit_sha}]",
            reason=(
                f"{count} evidence record(s) are anchored to release {release_id} / "
                f"commit {commit_sha}, but this bundle asserts {release.release_id} / "
                f"{release.commit_sha}. The verdict does not describe the release "
                "named in the header."
            ),
        )
        for (release_id, commit_sha), count in sorted(counts.items())
    ]


def _at_most_conditional(summary: Summary) -> Summary:
    """Degrade a ``ready`` verdict whose evidence is of another commit or another file.

    A `ready` verdict backed by such evidence is the actual harm, so the
    verdict is degraded as well as recorded. One-way only, mirroring
    apply_risk_mode: never a promotion.
    """
    if summary.release_status is ReleaseStatus.READY:
        return summary.model_copy(update={"release_status": ReleaseStatus.CONDITIONAL})
    return summary


def has_anchor_drift(bundle: EvidenceBundle) -> bool:
    """Whether some evidence of ``bundle`` is of another release or commit."""
    return bool(_release_anchor_drift(bundle.release, bundle.evidence))


def rederive_risk_verdict(bundle: EvidenceBundle) -> EvidenceBundle:
    """Re-apply the risk mode recorded in ``bundle`` to its current evidence.

    ``build_bundle`` applies ``--risk-mode`` to freshly collected evidence,
    which never carries EPSS / KEV intelligence: only ``enrich`` attaches it,
    to an existing bundle. Without this step the documented flow
    (``run --risk-mode epss-weighted``, then ``enrich``) could never change
    the verdict.

    The verdict is rebuilt from ``risk_assessment.base_release_status`` (the
    presence-based verdict) with the recorded mode and thresholds, then the
    release-anchor drift degradation is applied exactly as ``build_bundle``
    does. Re-enriching with a newer feed therefore reflects that feed instead
    of compounding the previous verdict. A bundle built in the default mode
    carries no ``risk_assessment`` and is returned unchanged.

    Raises ``ValueError`` when the recorded mode is not a known ``RiskMode``.
    """
    assessment = bundle.summary.risk_assessment
    if assessment is None:
        return bundle
    mode = RiskMode(assessment.mode)
    if mode is RiskMode.OFF:
        return bundle
    thresholds = RiskThresholds(
        epss_percentile_threshold=assessment.epss_percentile_threshold,
        kev_blocks=assessment.kev_blocks,
    )
    base = bundle.summary.model_copy(
        update={"release_status": assessment.base_release_status, "risk_assessment": None}
    )
    summary = apply_risk_mode(base, bundle.evidence, mode=mode, thresholds=thresholds)
    if has_anchor_drift(bundle):
        summary = _at_most_conditional(summary)
    return bundle.model_copy(update={"summary": summary})


def build_bundle(
    application: Application,
    release: ReleaseContext,
    evidence: list[NormalizedEvidence],
    *,
    catalog_path: str | Path | None = None,
    exceptions: list[EvidenceException] | None = None,
    risk_mode: RiskMode = RiskMode.OFF,
    risk_thresholds: RiskThresholds | None = None,
    collection_errors: list[CollectionError] | None = None,
    artifact_errors: list[CollectionError] | None = None,
) -> tuple[EvidenceBundle, list[ControlDefinition]]:
    """Build an EvidenceBundle from an already-normalized evidence set.

    ``artifact_errors`` are recorded like ``collection_errors``, and a release
    that has any is not ``ready``.
    """
    # The instant the waivers are judged at and the one the bundle carries, so
    # that a report never calls a waiver expired that the verdict relied on.
    now = datetime.now(tz=UTC)
    controls, catalog_ref = catalog_with_provenance(catalog_path)
    exception_list = exceptions or []
    evaluations, gaps = evaluate_controls(
        controls,
        evidence,
        exceptions=exception_list,
        application=application,
        release=release,
        now=now,
    )
    summary = build_summary(controls, evaluations, gaps)
    if artifact_errors:
        # Before the risk mode, which keeps this verdict as its base: `enrich`
        # derives the verdict again from there and cannot compare the files.
        summary = _at_most_conditional(summary)
    summary = apply_risk_mode(summary, evidence, mode=risk_mode, thresholds=risk_thresholds)

    errors = [*(collection_errors or []), *(artifact_errors or [])]
    drift = _release_anchor_drift(release, evidence)
    if drift:
        errors.extend(drift)
        summary = _at_most_conditional(summary)

    bundle = EvidenceBundle(
        bundle_id=_default_bundle_id(application, release, now),
        generated_at=now,
        application=application,
        release=release,
        catalog=catalog_ref,
        evidence=evidence,
        control_evaluations=evaluations,
        gaps=gaps,
        exceptions=exception_list,
        collection_errors=errors,
        summary=summary,
    )
    return bundle, controls


def run_pipeline(
    application: Application,
    release: ReleaseContext,
    *,
    artifacts_dirs: list[Path] | None = None,
    attestations_dirs: list[Path] | None = None,
    exceptions_dirs: list[Path] | None = None,
    extra_evidence: list[NormalizedEvidence] | None = None,
    extra_exceptions: list[EvidenceException] | None = None,
    output_dir: Path,
    catalog_path: str | Path | None = None,
    artifact_root: Path | None = None,
    risk_mode: RiskMode = RiskMode.OFF,
    risk_thresholds: RiskThresholds | None = None,
    profile: ReleaseProfile = ReleaseProfile.NONE,
    cra_context: CraReportingContext | None = None,
    fedramp_class: Literal["A", "B", "C", "D"] | None = None,
    strict_inputs: bool = False,
) -> BundleBuildResult:
    """Collect, evaluate, and export a bundle end-to-end.

    With ``strict_inputs``, an input that is not evidence for this release
    raises :class:`UnusedInputsError` before anything is written.
    """
    collector = LocalArtifactCollector(
        release=release,
        artifacts_dirs=artifacts_dirs or [],
        attestations_dirs=attestations_dirs or [],
        exceptions_dirs=exceptions_dirs or [],
        artifact_root=artifact_root,
    )
    report = collector.collect()
    evidence_records = list(report.evidence)
    if extra_evidence:
        evidence_records.extend(extra_evidence)
    exception_records = list(report.exceptions)
    if extra_exceptions:
        exception_records.extend(extra_exceptions)

    bundle, controls = build_bundle(
        application,
        release,
        evidence_records,
        catalog_path=catalog_path,
        exceptions=exception_records,
        risk_mode=risk_mode,
        risk_thresholds=risk_thresholds,
        # A file the caller supplied and the collector could not read is a
        # different state from a file that was never supplied. The console
        # warning dies with the CI log; the bundle is what survives.
        collection_errors=[
            CollectionError.clipped(error.path.as_posix(), error.reason) for error in report.errors
        ],
    )
    bundle = apply_profile(bundle, profile, cra_context=cra_context, fedramp_class=fedramp_class)
    unused = UnusedInputs(
        errors=bundle.collection_errors,
        ignored=report.ignored,
        other_commit=made_for_another_commit(bundle.evidence),
    )
    if strict_inputs and unused:
        raise UnusedInputsError(unused)

    ensure_directory(output_dir)
    reports = export_report_set(bundle, output_dir, inputs=report.sources)

    return BundleBuildResult(
        bundle=bundle,
        json_path=reports.json_path,
        markdown_path=reports.markdown_path,
        html_path=reports.html_path,
        collection_report=report,
        controls_used=controls,
        unused_inputs=unused,
    )
