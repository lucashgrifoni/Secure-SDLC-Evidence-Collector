"""Unit tests for the exception/waiver workflow."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, tzinfo
from pathlib import Path

import pytest

from evidence_collector.application.orchestrator import build_bundle
from evidence_collector.controls import default_catalog, evaluate_controls
from evidence_collector.domain.enums import (
    ConfidenceLevel,
    ControlCriticality,
    ControlEvaluationStatus,
    EvidenceStatus,
    EvidenceType,
    ReleaseStatus,
    SubjectType,
)
from evidence_collector.domain.models import (
    Application,
    ControlEvaluation,
    EvidenceException,
    EvidenceSource,
    ExceptionScope,
    Gap,
    NormalizedEvidence,
    ReleaseContext,
    Summary,
)
from evidence_collector.parsers import parse_exception
from evidence_collector.parsers._common import ParseError
from evidence_collector.scoring import build_summary


def _exception(
    control_id: str = "SSDF-PW.1",
    *,
    expires_in_days: int = 30,
    application: str | None = None,
    release_id: str | None = None,
) -> EvidenceException:
    approved = datetime(2026, 4, 10, tzinfo=UTC)
    return EvidenceException(
        exception_id=f"EXC-{control_id}",
        control_id=control_id,
        approver="appsec-lead@example.com",
        approved_at=approved,
        expires_at=approved + timedelta(days=expires_in_days),
        justification="No new trust boundary; follow-up scheduled for next quarter.",
        reference="JIRA-1234",
        scope=ExceptionScope(application=application, release_id=release_id),
    )


def test_exception_rejects_expires_before_approved() -> None:
    approved = datetime(2026, 4, 10, tzinfo=UTC)
    with pytest.raises(ValueError, match="expires_at"):
        EvidenceException(
            exception_id="EXC-1",
            control_id="SSDF-PW.1",
            approver="x@example.com",
            approved_at=approved,
            expires_at=approved - timedelta(hours=1),
            justification="reason long enough to pass validation",
        )


def test_exception_is_valid_for_scope() -> None:
    exc = _exception(application="payments-api", release_id="2026.04.10")
    now = datetime(2026, 4, 15, tzinfo=UTC)
    assert exc.is_valid_for("payments-api", "2026.04.10", now) is True
    assert exc.is_valid_for("other-app", "2026.04.10", now) is False
    assert exc.is_valid_for("payments-api", "2026.05.01", now) is False
    expired = datetime(2026, 8, 1, tzinfo=UTC)
    assert exc.is_valid_for("payments-api", "2026.04.10", expired) is False


def test_waiver_turns_missing_control_into_waived() -> None:
    catalog = default_catalog()
    app_ = Application(name="payments-api", repository="acme/payments-api")
    release = ReleaseContext(release_id="2026.04.10", commit_sha="abcdef1234567890")
    exc = _exception(
        control_id="ORG-REL-ROLLBACK",
        application="payments-api",
        release_id="2026.04.10",
    )
    now = datetime(2026, 4, 15, tzinfo=UTC)

    evaluations, gaps = evaluate_controls(
        catalog,
        [],  # no evidence at all
        exceptions=[exc],
        application=app_,
        release=release,
        now=now,
    )

    rollback = next(e for e in evaluations if e.control_id == "ORG-REL-ROLLBACK")
    assert rollback.evaluation_status == ControlEvaluationStatus.WAIVED
    assert rollback.exception_refs == ["EXC-ORG-REL-ROLLBACK"]

    # With every other critical control still missing, release remains
    # not_ready — the waiver only neutralizes ORG-REL-ROLLBACK.
    summary = build_summary(catalog, evaluations, gaps)
    assert summary.release_status == ReleaseStatus.NOT_READY
    assert summary.controls_waived == 1


class _TickingClock(datetime):
    """A clock that moves an hour each time somebody reads it."""

    reads = 0

    @classmethod
    def now(cls, tz: tzinfo | None = None) -> _TickingClock:
        cls.reads += 1
        return cls(2026, 4, 10, 12 + cls.reads, tzinfo=tz)


def test_one_instant_decides_every_waiver_and_dates_the_bundle(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A waiver that expires during the run must not hold for some controls only."""
    monkeypatch.setattr(_TickingClock, "reads", 0)
    for module in ("controls.engine", "application.orchestrator", "domain.models"):
        monkeypatch.setattr(f"evidence_collector.{module}.datetime", _TickingClock, raising=False)
    controls = ("ORG-CODE-REVIEW", "ORG-RELEASE-APPROVAL", "ORG-REL-ROLLBACK")
    waivers = [
        EvidenceException(
            exception_id=f"EXC-{number}",
            control_id=control_id,
            approver="appsec-lead",
            approved_at=datetime(2026, 4, 1, tzinfo=UTC),
            expires_at=datetime(2026, 4, 10, 15, 30, tzinfo=UTC),
            justification="The review happened outside the repository.",
        )
        for number, control_id in enumerate(controls)
    ]

    bundle, _ = build_bundle(
        Application(name="payments-api", repository="acme/payments-api"),
        ReleaseContext(release_id="2026.04.10", commit_sha="abcdef1234567890"),
        [],
        exceptions=waivers,
    )

    statuses = [e.evaluation_status for e in bundle.control_evaluations if e.control_id in controls]
    assert statuses == [ControlEvaluationStatus.WAIVED] * 3
    assert {e.evaluated_at for e in bundle.control_evaluations} == {bundle.generated_at}


def test_expired_waiver_does_not_apply() -> None:
    catalog = default_catalog()
    exc = _exception(control_id="ORG-REL-ROLLBACK")
    now = datetime(2027, 4, 15, tzinfo=UTC)  # well past the 30-day expiry
    evaluations, _ = evaluate_controls(
        catalog, [], exceptions=[exc], application="payments-api", release="2026.04.10", now=now
    )
    rollback = next(e for e in evaluations if e.control_id == "ORG-REL-ROLLBACK")
    assert rollback.evaluation_status == ControlEvaluationStatus.MISSING


def test_parse_exception_yaml(tmp_path: Path) -> None:
    path = tmp_path / "EXC-1.yaml"
    path.write_text(
        """
exception_id: EXC-2026-001
control_id: SSDF-PW.1
approver: appsec-lead@example.com
approved_at: 2026-04-10T10:00:00Z
expires_at: 2026-07-10T10:00:00Z
justification: "No new trust boundaries. TM update scheduled next quarter."
reference: JIRA-1234
scope:
  application: payments-api
  release_id: 2026.04.10
""",
        encoding="utf-8",
    )
    exc = parse_exception(path)
    assert exc.exception_id == "EXC-2026-001"
    assert exc.scope.application == "payments-api"
    assert exc.scope.release_id == "2026.04.10"


def test_parse_exception_rejects_short_justification(tmp_path: Path) -> None:
    path = tmp_path / "bad.yaml"
    path.write_text(
        """
exception_id: EXC-2026-002
control_id: SSDF-PW.1
approver: a@example.com
approved_at: 2026-04-10T10:00:00Z
expires_at: 2026-05-10T10:00:00Z
justification: "short"
""",
        encoding="utf-8",
    )
    with pytest.raises(ParseError):
        parse_exception(path)


def test_parse_exception_rejects_missing_required_fields(tmp_path: Path) -> None:
    path = tmp_path / "missing.yaml"
    path.write_text(
        """
exception_id: EXC-2026-099
control_id: SSDF-PW.1
""",
        encoding="utf-8",
    )
    with pytest.raises(ParseError, match="missing required fields"):
        parse_exception(path)


def test_parse_exception_rejects_invalid_iso_datetime(tmp_path: Path) -> None:
    path = tmp_path / "bad_dt.yaml"
    path.write_text(
        """
exception_id: EXC-2026-100
control_id: SSDF-PW.1
approver: appsec-lead@example.com
approved_at: "not-a-real-datetime"
expires_at: 2026-07-10T10:00:00Z
justification: "No new trust boundary; follow-up scheduled for next quarter."
""",
        encoding="utf-8",
    )
    with pytest.raises(ParseError, match="Invalid ISO 8601 datetime"):
        parse_exception(path)


def test_parse_exception_rejects_unsupported_datetime_type(tmp_path: Path) -> None:
    # Pure JSON cannot represent native datetimes, so an integer is treated
    # as an unsupported type by the parser's _parse_datetime helper.
    path = tmp_path / "bad_type.json"
    path.write_text(
        """
{
  "exception_id": "EXC-2026-101",
  "control_id": "SSDF-PW.1",
  "approver": "appsec-lead@example.com",
  "approved_at": 12345,
  "expires_at": "2026-07-10T10:00:00Z",
  "justification": "No new trust boundary; follow-up scheduled for next quarter."
}
""",
        encoding="utf-8",
    )
    with pytest.raises(ParseError, match="Unsupported approved_at type"):
        parse_exception(path)


def test_parse_exception_rejects_non_mapping_scope(tmp_path: Path) -> None:
    path = tmp_path / "bad_scope.yaml"
    path.write_text(
        """
exception_id: EXC-2026-102
control_id: SSDF-PW.1
approver: appsec-lead@example.com
approved_at: 2026-04-10T10:00:00Z
expires_at: 2026-07-10T10:00:00Z
justification: "No new trust boundary; follow-up scheduled for next quarter."
scope: "payments-api"
""",
        encoding="utf-8",
    )
    with pytest.raises(ParseError, match=r"scope.*must be a mapping"):
        parse_exception(path)


# ---------------------------------------------------------------------------
# The demo waiver fixture must not rot silently (FIX-01)
#
# `examples/sample_release/exceptions/EXC-2026-DEMO-001.yaml` is the only way
# to demonstrate the WAIVED state. Its `expires_at` lapsed on 2026-08-05 and
# the documented command in that folder's README silently stopped reproducing:
# `waived=1` became `waived=0`, `missing=5` became `missing=6`, and nothing
# failed. A date-bearing fixture needs a test that trips before the date does.
# ---------------------------------------------------------------------------

_DEMO_WAIVER = Path("examples/sample_release/exceptions/EXC-2026-DEMO-001.yaml")
_RENEW_MARGIN = timedelta(days=180)


def test_demo_waiver_fixture_is_not_close_to_expiring() -> None:
    exc = parse_exception(_DEMO_WAIVER)
    remaining = exc.expires_at - datetime.now(tz=UTC)
    assert remaining > _RENEW_MARGIN, (
        f"{_DEMO_WAIVER} expires in {remaining.days} days. Renew expires_at "
        "before it lapses, or the documented waiver walkthrough in "
        "examples/sample_release/exceptions/README.md stops reproducing."
    )


def test_demo_waiver_still_produces_a_waived_control(sample_release_root: Path) -> None:
    """The state the fixture exists to demonstrate must actually be reachable."""
    exc = parse_exception(_DEMO_WAIVER)
    evaluations, _ = evaluate_controls(
        default_catalog(),
        [],
        exceptions=[exc],
        application=exc.scope.application,
        release=exc.scope.release_id,
    )
    waived = [e for e in evaluations if e.evaluation_status == ControlEvaluationStatus.WAIVED]
    assert [e.control_id for e in waived] == [exc.control_id]
    assert exc.exception_id in waived[0].exception_refs


# ---------------------------------------------------------------------------
# A waiver that did not apply must leave a trace (FIX-01)
#
# An expired or out-of-scope waiver was dropped in silence: it still appeared
# in `bundle.exceptions`, but the control came out MISSING with an empty
# `exception_refs` and a rationale that never mentioned it. An auditor could
# not tell "no exception was ever requested" from "an exception was requested
# and refused" — in a tool whose entire product is the audit trail.
# ---------------------------------------------------------------------------


def test_expired_waiver_is_named_in_the_rationale() -> None:
    expired = _exception(application="app", release_id="1.0.0", expires_in_days=1)
    evaluations, _ = evaluate_controls(
        default_catalog(),
        [],
        exceptions=[expired],
        application="app",
        release="1.0.0",
        now=expired.expires_at + timedelta(days=1),
    )
    target = next(e for e in evaluations if e.control_id == expired.control_id)
    assert target.evaluation_status == ControlEvaluationStatus.MISSING
    assert expired.exception_id in target.rationale
    assert "expired" in target.rationale


def test_out_of_scope_waiver_is_named_in_the_rationale() -> None:
    scoped = _exception(application="some-other-app", expires_in_days=3650)
    evaluations, _ = evaluate_controls(
        default_catalog(),
        [],
        exceptions=[scoped],
        application="the-app-being-released",
        release="1.0.0",
        now=scoped.approved_at + timedelta(days=1),
    )
    target = next(e for e in evaluations if e.control_id == scoped.control_id)
    assert target.evaluation_status == ControlEvaluationStatus.MISSING
    assert scoped.exception_id in target.rationale
    assert "out of scope" in target.rationale


def test_control_without_any_exception_keeps_a_clean_rationale() -> None:
    """The trace must only appear when an exception really was supplied."""
    evaluations, _ = evaluate_controls(default_catalog(), [], exceptions=[])
    for evaluation in evaluations:
        assert "exception was supplied" not in evaluation.rationale


def test_waiver_does_not_apply_before_its_approval_date() -> None:
    """A waiver approved for a future window must not waive anything today.

    `is_valid_for` only checked the upper bound (`now < expires_at`), so an
    exception with `approved_at` in the future was already in force: paste a
    2027 waiver into the exceptions directory today and the control flips to
    WAIVED immediately. The approval window has two ends, and a release gate
    that honours a not-yet-granted approval is exactly the failure mode the
    waiver file exists to prevent.
    """
    future = _exception()
    now = future.approved_at - timedelta(days=1)

    assert not future.is_valid_for(application="", release_id="", now=now)

    evaluations, _ = evaluate_controls(default_catalog(), [], exceptions=[future], now=now)
    target = next(e for e in evaluations if e.control_id == future.control_id)
    assert target.evaluation_status == ControlEvaluationStatus.MISSING
    assert target.exception_refs == []
    assert "not yet in effect" in target.rationale
    assert future.exception_id in target.rationale


def test_waiver_applies_exactly_on_its_approval_instant() -> None:
    """The lower bound is inclusive: the waiver is live the moment it starts."""
    exception = _exception()
    assert exception.is_valid_for(application="", release_id="", now=exception.approved_at)


@pytest.mark.parametrize("field", ["approved_at", "expires_at"])
def test_naive_waiver_timestamps_are_rejected_with_an_actionable_message(field: str) -> None:
    """A timestamp with no timezone has no defined instant, so it cannot be compared.

    Waiver windows are evaluated against an aware UTC `now`. A naive value
    used to reach that comparison and raise `TypeError: can't compare offset-naive
    and offset-aware datetimes` from deep inside the engine — the run died with a
    stack trace that never named the file or the field. YAML makes this easy to
    hit: `expires_at: 2026-12-31` parses to a naive datetime.
    """
    approved = datetime(2026, 4, 10, tzinfo=UTC)
    expires = approved + timedelta(days=30)
    timestamps = {"approved_at": approved, "expires_at": expires}
    timestamps[field] = timestamps[field].replace(tzinfo=None)

    with pytest.raises(ValueError) as excinfo:
        EvidenceException(
            exception_id="EXC-1",
            control_id="SSDF-PW.1",
            approver="appsec-lead@example.com",
            approved_at=timestamps["approved_at"],
            expires_at=timestamps["expires_at"],
            justification="No new trust boundary; follow-up scheduled for next quarter.",
        )

    message = str(excinfo.value)
    assert field in message
    assert "must carry a timezone" in message
    assert "2026-12-31T00:00:00Z" in message


def test_cli_helpers_agree_with_the_engine_about_which_waivers_are_live() -> None:
    """`exceptions list` called a future-dated waiver "active"; the gate refuses it.

    Both commands tested only the upper bound, so a waiver approved for 2099
    printed "valid" with exit 0 and was counted "1 active", while `run` and
    `evaluate` reported the same file as not yet in effect. A reporting command
    that disagrees with the release gate about which waivers are live is worse
    than one that says nothing at all.
    """
    from evidence_collector.cli.commands.exceptions import _in_force, _window_note

    waiver = _exception()
    inside = waiver.approved_at + timedelta(days=1)
    before = waiver.approved_at - timedelta(days=1)
    after = waiver.expires_at + timedelta(days=1)

    assert _in_force(waiver, inside) is True
    assert _in_force(waiver, before) is False
    assert _in_force(waiver, after) is False

    # The upper bound is exclusive: at the expiry instant the waiver is over.
    at_expiry = waiver.expires_at
    assert _in_force(waiver, at_expiry) is False

    # Whatever the engine decides, the note explains it.
    for now in (inside, before, after, at_expiry):
        assert bool(_window_note(waiver, now)) is not _in_force(waiver, now)
        assert waiver.is_valid_for(application="", release_id="", now=now) == _in_force(waiver, now)

    assert "NOT YET IN EFFECT" in _window_note(waiver, before)
    assert "EXPIRED" in _window_note(waiver, after)
    assert "EXPIRED" in _window_note(waiver, at_expiry)


# ---------------------------------------------------------------------------
# A waiver is what turns a single gap into a release (D41)
#
# Mutation testing on 4.0.0 found every waiver test ran against an evidence set
# with many other critical gaps, so the verdict was NOT_READY either way. These
# mutants survived: waived gaps keeping their criticality (the waiver no longer
# unblocks anything), a waiver flipping an already-MET control to WAIVED,
# waived controls earning zero coverage, and waived controls dropped from the
# confidence average. Here the waived control is the only gap.
# ---------------------------------------------------------------------------

_FULL_EVIDENCE_TYPES = (
    EvidenceType.SAST_SCAN,
    EvidenceType.SCA_SCAN,
    EvidenceType.SECRETS_SCAN,
    EvidenceType.DAST_SCAN,
    EvidenceType.SBOM,
    EvidenceType.TEST_RESULT,
    EvidenceType.CODE_REVIEW,
    EvidenceType.PR_METADATA,
    EvidenceType.THREAT_MODEL,
    EvidenceType.RELEASE_APPROVAL,
    EvidenceType.ROLLBACK_PLAN,
    EvidenceType.ARTIFACT_SIGNATURE,
    EvidenceType.ARTIFACT_ATTESTATION,
)
_WAIVER_NOW = datetime(2026, 4, 15, tzinfo=UTC)


def _evidence_without(*left_out: EvidenceType) -> list[NormalizedEvidence]:
    return [
        NormalizedEvidence(
            evidence_id=f"ev-{evidence_type.value}",
            evidence_type=evidence_type,
            source=EvidenceSource(name="t", kind="t"),
            producer="t",
            subject_type=SubjectType.COMMIT,
            subject_ref="abcdef1234567",
            status=(
                EvidenceStatus.GENERATED
                if evidence_type == EvidenceType.SBOM
                else EvidenceStatus.PASSED
            ),
            confidence=ConfidenceLevel.HIGH,
            release_id="2026.04.10",
            commit_sha="abcdef1234567",
        )
        for evidence_type in _FULL_EVIDENCE_TYPES
        if evidence_type not in left_out
    ]


def _run_with(
    exceptions: list[EvidenceException], *left_out: EvidenceType
) -> tuple[list[ControlEvaluation], list[Gap], Summary]:
    catalog = default_catalog()
    evaluations, gaps = evaluate_controls(
        catalog,
        _evidence_without(*left_out),
        exceptions=exceptions,
        application="payments-api",
        release="2026.04.10",
        now=_WAIVER_NOW,
    )
    return evaluations, gaps, build_summary(catalog, evaluations, gaps)


def test_the_only_gap_blocks_the_release_without_its_waiver() -> None:
    evaluations, _, summary = _run_with([], EvidenceType.ROLLBACK_PLAN)
    rollback = next(e for e in evaluations if e.control_id == "ORG-REL-ROLLBACK")
    assert rollback.evaluation_status == ControlEvaluationStatus.MISSING
    assert summary.release_status == ReleaseStatus.NOT_READY
    # 17 weight units in the default catalog (13 required x 1.0, 8 recommended
    # x 0.5); the missing rollback plan costs 1.0 of them: 16/17 -> 94.
    assert summary.evidence_coverage_score == 94
    # The MISSING control is outside the average; the other twelve are HIGH.
    assert summary.confidence_score == 100
    assert summary.missing_critical_evidence == ["ORG-REL-ROLLBACK:rollback_plan"]


def test_a_valid_waiver_for_the_only_gap_makes_the_release_ready() -> None:
    waiver = _exception(
        control_id="ORG-REL-ROLLBACK", application="payments-api", release_id="2026.04.10"
    )
    evaluations, gaps, summary = _run_with([waiver], EvidenceType.ROLLBACK_PLAN)

    rollback = next(e for e in evaluations if e.control_id == "ORG-REL-ROLLBACK")
    assert rollback.evaluation_status == ControlEvaluationStatus.WAIVED
    assert rollback.confidence == ConfidenceLevel.LOW
    assert rollback.exception_refs == [waiver.exception_id]
    assert rollback.missing_required_evidence_types == [EvidenceType.ROLLBACK_PLAN]

    # The gap stays visible to the auditor, but downgraded so it cannot block.
    rollback_gaps = [g for g in gaps if g.control_id == "ORG-REL-ROLLBACK"]
    assert [g.criticality for g in rollback_gaps] == [ControlCriticality.LOW]
    assert waiver.exception_id in rollback_gaps[0].description

    assert summary.release_status == ReleaseStatus.READY
    assert summary.controls_waived == 1
    assert summary.controls_missing == 0
    # A waived control earns its full weight.
    assert summary.evidence_coverage_score == 100
    # And it counts in the confidence average at LOW: (12 x 100 + 33) / 13 -> 95.
    assert summary.confidence_score == 95
    assert summary.missing_critical_evidence == []


def test_a_waiver_never_downgrades_a_control_that_is_already_met() -> None:
    waiver = _exception(control_id="SSDF-PW.7", application="payments-api", release_id="2026.04.10")
    evaluations, gaps, summary = _run_with([waiver])

    sast = next(e for e in evaluations if e.control_id == "SSDF-PW.7")
    assert sast.evaluation_status == ControlEvaluationStatus.MET
    assert sast.confidence == ConfidenceLevel.HIGH
    assert "waived" not in sast.rationale
    assert not gaps
    assert summary.controls_waived == 0
    assert summary.controls_met == len(evaluations)
    assert summary.confidence_score == 100


def test_a_waiver_for_another_control_does_not_waive_this_one() -> None:
    waiver = _exception(control_id="SSDF-PW.7", application="payments-api", release_id="2026.04.10")
    evaluations, _, summary = _run_with([waiver], EvidenceType.ROLLBACK_PLAN)
    rollback = next(e for e in evaluations if e.control_id == "ORG-REL-ROLLBACK")
    assert rollback.evaluation_status == ControlEvaluationStatus.MISSING
    assert rollback.exception_refs == []
    assert summary.release_status == ReleaseStatus.NOT_READY


# ---------------------------------------------------------------------------
# Waiver window boundaries (D70)
#
# The window is half-open, [approved_at, expires_at). Every comparison on it
# could be flipped between strict and non-strict without a test failing on
# 4.0.0, because no test sat exactly on a boundary.
# ---------------------------------------------------------------------------


def test_waiver_is_not_valid_at_its_expiry_instant() -> None:
    waiver = _exception()
    assert waiver.is_valid_for(application="", release_id="", now=waiver.expires_at) is False
    just_before = waiver.expires_at - timedelta(microseconds=1)
    assert waiver.is_valid_for(application="", release_id="", now=just_before) is True


def test_a_zero_length_waiver_window_is_rejected() -> None:
    approved = datetime(2026, 4, 10, tzinfo=UTC)
    with pytest.raises(ValueError, match="expires_at must be strictly after approved_at"):
        EvidenceException(
            exception_id="EXC-ZERO",
            control_id="SSDF-PW.1",
            approver="appsec-lead@example.com",
            approved_at=approved,
            expires_at=approved,
            justification="No new trust boundary; follow-up scheduled for next quarter.",
        )


def test_engine_calls_a_waiver_expired_at_its_expiry_instant() -> None:
    waiver = _exception(application="app", release_id="1.0.0")
    evaluations, _ = evaluate_controls(
        default_catalog(),
        [],
        exceptions=[waiver],
        application="app",
        release="1.0.0",
        now=waiver.expires_at,
    )
    target = next(e for e in evaluations if e.control_id == waiver.control_id)
    assert target.evaluation_status == ControlEvaluationStatus.MISSING
    assert target.exception_refs == []
    assert f"{waiver.exception_id} (expired {waiver.expires_at.isoformat()})" in target.rationale
    assert "out of scope" not in target.rationale


_WAIVER_BODY = (
    "exception_id: EXC-2026-009\n"
    "control_id: SSDF-PS.2\n"
    "approver: appsec-lead@example.com\n"
    "approved_at: 2026-04-10T10:00:00Z\n"
    "expires_at: 2099-07-10T10:00:00Z\n"
    'justification: "Signing pipeline migration tracked in JIRA-77."\n'
)


@pytest.mark.parametrize(
    ("extra", "unknown"),
    [
        ("scop:\n  application: some-other-app\n", "scop"),
        ("scope:\n  app: some-other-app\n", "app"),
        ("expiry: 2099-01-01T00:00:00Z\n", "expiry"),
    ],
)
def test_a_misspelt_waiver_key_is_refused_instead_of_widening_the_waiver(
    tmp_path: Path, extra: str, unknown: str
) -> None:
    """A dropped `scop:` or `app:` left the waiver global and covered every release."""
    path = tmp_path / "EXC-typo.yaml"
    path.write_text(_WAIVER_BODY + extra, encoding="utf-8")
    with pytest.raises(ParseError, match=rf"unknown fields \['{unknown}'\]"):
        parse_exception(path)


def test_a_misspelt_scope_no_longer_waives_a_critical_gap_for_every_release(
    tmp_path: Path, sample_release_root: Path
) -> None:
    """End to end: the typo used to flip the release from not_ready (exit 2) to conditional (0).

    Run as a real process so the CLI's exit-code mapping applies.
    """
    import json
    import shutil
    import subprocess
    import sys

    attestations = tmp_path / "attestations"
    shutil.copytree(sample_release_root / "attestations", attestations)
    (attestations / "artifact_signature.yaml").unlink()
    waivers = tmp_path / "exceptions"
    waivers.mkdir()
    (waivers / "EXC-typo.yaml").write_text(
        _WAIVER_BODY + "scop:\n  application: some-other-app\n", encoding="utf-8"
    )
    out = tmp_path / "out"
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "evidence_collector.cli.main",
            "run",
            "--application",
            "payments-api",
            "--repository",
            "acme/payments-api",
            "--release-id",
            "2026.04.10",
            "--commit-sha",
            "abcdef1234567890",
            "--artifacts-dir",
            str(sample_release_root / "artifacts"),
            "--attestations-dir",
            str(attestations),
            "--exceptions-dir",
            str(waivers),
            "--output-dir",
            str(out),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert result.returncode == 2, result.stdout + result.stderr
    bundle = json.loads((out / "bundle.json").read_text(encoding="utf-8"))
    assert bundle["summary"]["release_status"] == "not_ready"
    assert any("scop" in str(error) for error in bundle["collection_errors"])
