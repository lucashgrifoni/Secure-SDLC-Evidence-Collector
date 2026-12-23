"""Whether the parts of a bundle agree with each other.

An evaluation follows from the evidence and the waivers, and the summary from
the evaluations, the gaps and the risk assessment. This module derives them
again with the engine and names what differs.

It reads the bundle alone and opens no artifact and no control catalog. So it
cannot check ``evidence_coverage_score``, which needs the weights of the
catalog, nor that a control names every type of evidence it asks for, and it
cannot find a change made to every part at once.
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence

from evidence_collector.application.artifact_check import is_artifact_error
from evidence_collector.application.orchestrator import rederive_risk_verdict, release_anchor_drift
from evidence_collector.controls.engine import evaluate_controls
from evidence_collector.domain.enums import (
    ControlCriticality,
    ControlEvaluationStatus,
    EvidenceType,
    ReleaseStatus,
)
from evidence_collector.domain.models import (
    ControlDefinition,
    ControlEvaluation,
    EvidenceBundle,
)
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
        *_in_the_gaps(bundle),
        *_in_the_records(bundle),
        *_in_the_scores(bundle),
        *_in_the_verdict(bundle),
    ]


# What the engine derives for a control. The rest of an evaluation is prose or
# comes from the catalog.
_DERIVED = (
    "evaluation_status",
    "evidence_refs",
    "missing_required_evidence_types",
    "missing_recommended_evidence_types",
    "confidence",
    "exception_refs",
)


def _in_the_evaluations(bundle: EvidenceBundle) -> Iterator[str]:
    for recorded in bundle.control_evaluations:
        derived = _evaluate_again(recorded, bundle)
        if derived is None:
            yield f"control {recorded.control_id} names no evidence, neither present nor missing"
            continue
        for name in _DERIVED:
            before, after = _text(getattr(recorded, name)), _text(getattr(derived, name))
            if before != after:
                yield (
                    f"control {recorded.control_id} has {name} {before}, "
                    f"and the evidence and waivers give {after}"
                )


def _evaluate_again(
    recorded: ControlEvaluation, bundle: EvidenceBundle
) -> ControlEvaluation | None:
    """Run the engine for the types of evidence that ``recorded`` has or lacks.

    A type that is present counts as required. Whether the catalog only
    recommends it makes no difference to an evaluation that has it.
    """
    types = {item.evidence_id: item.evidence_type for item in bundle.evidence}
    present = [types[ref] for ref in recorded.evidence_refs]
    required = [*present, *recorded.missing_required_evidence_types]
    recommended = recorded.missing_recommended_evidence_types
    if not required and not recommended:
        return None
    control = ControlDefinition(
        control_id=recorded.control_id,
        framework=recorded.framework,
        name=recorded.control_name,
        description=recorded.control_name,
        criticality=recorded.criticality,
        required_evidence_types=list(dict.fromkeys(required)),
        recommended_evidence_types=recommended,
    )
    evaluations, _ = evaluate_controls(
        [control],
        bundle.evidence,
        exceptions=bundle.exceptions,
        application=bundle.application,
        release=bundle.release,
        now=bundle.generated_at,
    )
    return evaluations[0]


def _text(value: str | Sequence[str]) -> str:
    """Write a status or a list of names, whose order says nothing."""
    names = [value] if isinstance(value, str) else sorted(set(value))
    return ", ".join(map(str, names)) or "none"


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


def _in_the_records(bundle: EvidenceBundle) -> Iterator[str]:
    count = len(bundle.control_evaluations)
    if bundle.catalog and bundle.catalog.control_count != count:
        yield f"catalog.control_count is {bundle.catalog.control_count}, and {count} are evaluated"
    paths = {error.path for error in bundle.collection_errors}
    for drift in release_anchor_drift(bundle.release, bundle.evidence):
        if drift.path not in paths:
            yield f"{drift.path} is of another release or commit, and no collection error says so"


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
        or (risk is None and release_anchor_drift(bundle.release, bundle.evidence))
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
