"""Whether the parts of a bundle agree with each other.

The summary of a bundle follows from its control evaluations, gaps, evidence
and risk assessment. This module derives it again and names what differs. It
reads the bundle alone: it opens no artifact and no control catalog. So it
cannot check ``evidence_coverage_score``, which needs the weights of the
catalog, nor that a control names every type of evidence it asks for, and it
cannot find a change made to every part at once.
"""

from __future__ import annotations

from collections.abc import Iterator

from evidence_collector.application.artifact_check import is_artifact_error
from evidence_collector.application.orchestrator import has_anchor_drift, rederive_risk_verdict
from evidence_collector.controls.engine import exceptions_in_force, is_satisfying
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
from evidence_collector.scoring.risk import RiskMode


def find_inconsistencies(bundle: EvidenceBundle) -> list[str]:
    """Say in one sentence each what in ``bundle`` contradicts the rest of it."""
    return [
        *_in_the_evaluations(bundle),
        *_in_the_waivers(bundle),
        *_in_the_gaps(bundle),
        *_in_the_scores(bundle),
        *_in_the_verdict(bundle),
    ]


def _in_the_evaluations(bundle: EvidenceBundle) -> Iterator[str]:
    evidence = {item.evidence_id: item for item in bundle.evidence}
    present = {item.evidence_type for item in bundle.evidence if is_satisfying(item)}
    for evaluation in bundle.control_evaluations:
        control = f"control {evaluation.control_id}"
        status, expected = evaluation.evaluation_status, _status_of(evaluation)
        if status is not expected:
            yield f"{control} is {status.value}, and its missing evidence makes it {expected.value}"
        elif status is ControlEvaluationStatus.MET and not evaluation.evidence_refs:
            yield f"{control} is met and names no evidence"
        for ref in evaluation.evidence_refs:
            if not is_satisfying(evidence[ref]):
                yield f"{control} counts evidence {ref}, which is {evidence[ref].status.value}"
        for kind in (
            *evaluation.missing_required_evidence_types,
            *evaluation.missing_recommended_evidence_types,
        ):
            if kind in present:
                yield f"{control} lacks {kind.value}, and the bundle has evidence of that type"


def _in_the_waivers(bundle: EvidenceBundle) -> Iterator[str]:
    for evaluation in bundle.control_evaluations:
        in_force = exceptions_in_force(
            evaluation.control_id,
            bundle.exceptions,
            bundle.application.name,
            bundle.release.release_id,
            bundle.generated_at,
        )
        if set(evaluation.exception_refs) != {waiver.exception_id for waiver in in_force}:
            names = ", ".join(waiver.exception_id for waiver in in_force) or "none"
            yield (
                f"control {evaluation.control_id} names the waivers "
                f"{', '.join(evaluation.exception_refs) or 'none'}, "
                f"and the ones in force for it are {names}"
            )


def _status_of(evaluation: ControlEvaluation) -> ControlEvaluationStatus:
    """The status that the engine gives for the missing evidence of ``evaluation``."""
    if evaluation.missing_required_evidence_types:
        waived = bool(evaluation.exception_refs)
        return ControlEvaluationStatus.WAIVED if waived else ControlEvaluationStatus.MISSING
    if evaluation.missing_recommended_evidence_types:
        return ControlEvaluationStatus.PARTIAL
    return ControlEvaluationStatus.MET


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
    expected = compute_release_status(bundle.control_evaluations, bundle.gaps)
    risk = summary.risk_assessment
    base = risk.base_release_status if risk else summary.release_status
    # The drift lowers the verdict after the risk mode, which is derived again below.
    if expected is ReleaseStatus.READY and (
        any(map(is_artifact_error, bundle.collection_errors))
        or (risk is None and has_anchor_drift(bundle))
    ):
        expected = ReleaseStatus.CONDITIONAL
    if base is not expected:
        name = "risk_assessment.base_release_status" if risk else "release_status"
        yield f"summary.{name} is {base.value}, and the rest of the bundle gives {expected.value}"
    if risk is None:
        return
    if risk.mode != RiskMode.EPSS_WEIGHTED:
        yield f"summary.risk_assessment has the mode {risk.mode}, which writes no assessment"
        return
    derived = rederive_risk_verdict(bundle).summary
    if derived.release_status is not summary.release_status:
        yield (
            f"summary.release_status is {summary.release_status.value}, and the risk assessment "
            f"gives {derived.release_status.value}"
        )
    again = derived.risk_assessment
    if again and again.model_dump(exclude={"rationale"}) != risk.model_dump(exclude={"rationale"}):
        yield "summary.risk_assessment does not follow from the evidence"
