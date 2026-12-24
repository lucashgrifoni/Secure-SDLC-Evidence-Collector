"""What a waiver covers, in the words the console, the events and the reports share.

These are warnings. The engine applies a waiver by its control, window and
scope alone, and nothing here changes a verdict.
"""

from __future__ import annotations

import math
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta

from evidence_collector.controls.engine import exception_not_in_force_reason
from evidence_collector.domain.enums import ControlEvaluationStatus
from evidence_collector.domain.models import EvidenceBundle, EvidenceException

# The longest three calendar months. Past that, a waiver is likely to outlive
# the release somebody approved it for.
LONG_WAIVER_DAYS = 92


def waiver_days(exc: EvidenceException) -> int:
    """How long ``exc`` lasts, in days rounded up."""
    return math.ceil((exc.expires_at - exc.approved_at) / timedelta(days=1))


def coverage_warnings(exc: EvidenceException) -> list[str]:
    """What makes ``exc`` cover more than one release for a while."""
    warnings = []
    if not (exc.scope.application or exc.scope.release_id):
        warnings.append("covers every application and release")
    days = waiver_days(exc)
    if days > LONG_WAIVER_DAYS:
        warnings.append(f"lasts {days} days")
    return warnings


def unknown_control(control_id: str, catalog_ids: Iterable[str]) -> str | None:
    """Say that the catalog has no ``control_id``, or None when it has.

    An id with the same letters and digits is suggested. One that differs in a
    letter or a digit is another control.
    """
    known = list(catalog_ids)
    if control_id in known:
        return None
    close = [other for other in known if _letters(other) == _letters(control_id)]
    hint = f", did you mean {' or '.join(close)}?" if close else ""
    return f"the catalog has no control {control_id}{hint}"


def _letters(control_id: str) -> str:
    return "".join(filter(str.isalnum, control_id)).casefold()


def bundle_clock(bundle: EvidenceBundle) -> datetime:
    """When the bundle was generated. A time with no timezone means UTC."""
    generated = bundle.generated_at
    return generated if generated.tzinfo else generated.replace(tzinfo=UTC)


def waived_control_ids(bundle: EvidenceBundle) -> list[str]:
    """The controls that a waiver covers in ``bundle``, sorted."""
    return sorted(
        evaluation.control_id
        for evaluation in bundle.control_evaluations
        if evaluation.evaluation_status is ControlEvaluationStatus.WAIVED
    )


def applied_exception_ids(bundle: EvidenceBundle) -> set[str]:
    """The waivers that a WAIVED control of ``bundle`` refers to."""
    return {
        ref
        for evaluation in bundle.control_evaluations
        if evaluation.evaluation_status is ControlEvaluationStatus.WAIVED
        for ref in evaluation.exception_refs
    }


def release_warnings(bundle: EvidenceBundle) -> list[tuple[EvidenceException, list[str]]]:
    """The waivers of this release that a person should look at, and why.

    A waiver that was applied is judged by what it covers. One that is in force
    for the release and names no control of the catalog waived nothing. The
    others say nothing about this verdict: a shared directory also holds the
    waivers of other applications, which may use another catalog.
    """
    applied = applied_exception_ids(bundle)
    catalog_ids = [evaluation.control_id for evaluation in bundle.control_evaluations]
    release = (bundle.application.name, bundle.release.release_id, bundle_clock(bundle))
    found = []
    for exc in bundle.exceptions:
        if exc.exception_id in applied:
            warnings = coverage_warnings(exc)
        elif exception_not_in_force_reason(exc, *release):
            continue
        else:
            unknown = unknown_control(exc.control_id, catalog_ids)
            warnings = [unknown] if unknown else []
        if warnings:
            found.append((exc, warnings))
    return found
