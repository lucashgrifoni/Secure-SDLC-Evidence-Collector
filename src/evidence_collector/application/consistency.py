"""Whether the parts of a bundle agree with each other.

The summary of a bundle follows from its control evaluations, gaps, evidence
and risk assessment. This module derives it again and names what differs. It
reads the bundle alone: it opens no artifact and no control catalog, so it
cannot check ``evidence_coverage_score``, which needs the weights of the
catalog, and it cannot find a change made to every part at once.
"""

from __future__ import annotations

from collections.abc import Iterator

from evidence_collector.application.orchestrator import has_anchor_drift, rederive_risk_verdict
from evidence_collector.domain.enums import (
    ControlCriticality,
    ControlEvaluationStatus,
    EvidenceType,
    ReleaseStatus,
)
from evidence_collector.domain.models import ControlEvaluation, EvidenceBundle
from evidence_collector.scoring.engine import (
    compute_confidence_score,
    compute_release_status,
    count_statuses,
    missing_critical_evidence,
)


def find_inconsistencies(bundle: EvidenceBundle) -> list[str]:
    """Say in one sentence each what in ``bundle`` contradicts the rest of it."""
    return [
        *_in_the_evaluations(bundle),
        *_in_the_gaps(bundle),
        *_in_the_scores(bundle),
        *_in_the_verdict(bundle),
    ]


def _in_the_evaluations(bundle: EvidenceBundle) -> Iterator[str]:
    for evaluation in bundle.control_evaluations:
        status = evaluation.evaluation_status
        expected = _status_of(evaluation)
        if status not in expected:
            yield (
                f"control {evaluation.control_id} is {status.value}, and its missing evidence "
                f"makes it {' or '.join(s.value for s in expected)}"
            )


def _status_of(evaluation: ControlEvaluation) -> tuple[ControlEvaluationStatus, ...]:
    """The statuses that the missing evidence of ``evaluation`` allows."""
    if evaluation.missing_required_evidence_types:
        if evaluation.exception_refs:
            return (ControlEvaluationStatus.WAIVED,)
        return (ControlEvaluationStatus.MISSING,)
    if evaluation.missing_recommended_evidence_types:
        return (ControlEvaluationStatus.PARTIAL,)
    return (ControlEvaluationStatus.MET, ControlEvaluationStatus.NOT_APPLICABLE)


def _in_the_gaps(bundle: EvidenceBundle) -> Iterator[str]:
    low = ControlCriticality.LOW
    expected: set[tuple[str, EvidenceType | None, ControlCriticality]] = set()
    for evaluation in bundle.control_evaluations:
        waived = evaluation.evaluation_status is ControlEvaluationStatus.WAIVED
        required = low if waived else evaluation.criticality
        lacks_required = evaluation.missing_required_evidence_types
        lacks_recommended = evaluation.missing_recommended_evidence_types
        expected.update((evaluation.control_id, kind, required) for kind in lacks_required)
        expected.update((evaluation.control_id, kind, low) for kind in lacks_recommended)
    recorded = {(gap.control_id, gap.evidence_type, gap.criticality) for gap in bundle.gaps}
    for control_id, kind, criticality in sorted(expected - recorded, key=str):
        yield f"no {criticality.value} gap for {control_id}, which lacks {_name(kind)}"
    for control_id, kind, criticality in sorted(recorded - expected, key=str):
        yield f"a {criticality.value} gap for {control_id}, which does not lack {_name(kind)}"


def _name(kind: EvidenceType | None) -> str:
    return kind.value if kind else "evidence"


def _in_the_scores(bundle: EvidenceBundle) -> Iterator[str]:
    summary, evaluations = bundle.summary, bundle.control_evaluations
    names = ("met", "partial", "missing", "waived", "not_applicable")
    derived: dict[str, object] = {
        f"controls_{name}": count
        for name, count in zip(names, count_statuses(evaluations), strict=True)
    }
    derived["total_controls"] = len(evaluations)
    derived["confidence_score"] = compute_confidence_score(evaluations)
    derived["missing_critical_evidence"] = missing_critical_evidence(evaluations)
    for name, value in derived.items():
        recorded = getattr(summary, name)
        if recorded != value:
            yield f"summary.{name} is {recorded}, and the control evaluations give {value}"


def _in_the_verdict(bundle: EvidenceBundle) -> Iterator[str]:
    summary = bundle.summary
    presence = compute_release_status(bundle.control_evaluations, bundle.gaps)
    risk = summary.risk_assessment
    base = risk.base_release_status if risk else summary.release_status
    # Evidence of another release or a changed artifact lowers `ready`, and is recorded.
    lowered = presence is ReleaseStatus.READY and bool(bundle.collection_errors)
    allowed = {presence, ReleaseStatus.CONDITIONAL} if lowered else {presence}
    if risk is None and has_anchor_drift(bundle):
        allowed.discard(ReleaseStatus.READY)
        allowed = allowed or {ReleaseStatus.CONDITIONAL}
    if base not in allowed:
        name = "risk_assessment.base_release_status" if risk else "release_status"
        expected = " or ".join(sorted(status.value for status in allowed))
        yield f"summary.{name} is {base.value}, and the control evaluations give {expected}"
    if risk is None:
        return
    try:
        derived = rederive_risk_verdict(bundle).summary
    except ValueError:
        yield f"summary.risk_assessment has the unknown mode {risk.mode}"
        return
    if derived.release_status is not summary.release_status:
        yield (
            f"summary.release_status is {summary.release_status.value}, and the risk assessment "
            f"gives {derived.release_status.value}"
        )
    again = derived.risk_assessment
    if again and again.model_dump(exclude={"rationale"}) != risk.model_dump(exclude={"rationale"}):
        yield "summary.risk_assessment does not follow from the evidence"
