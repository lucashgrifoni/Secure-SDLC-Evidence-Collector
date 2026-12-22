"""garak prompt-injection report parser.

garak (https://github.com/NVIDIA/garak) probes LLMs for prompt injection,
jailbreaks and refusal bypass. It writes ``garak.<run>.report.jsonl``: one
JSON record per line, told apart by ``entry_type``. The ones read here:

* ``start_run setup`` holds the target under test, in ``plugins.target_name``
  and ``plugins.target_type`` (``plugins.model_*`` before 0.13.1)
* ``init`` holds the garak version
* ``attempt`` is one prompt with its outputs. garak writes it when the target
  answers and again, with ``detector_results``, once the detectors ran
* ``eval`` is what one detector concluded about one probe, the line garak
  prints as PASS, FAIL or SKIP
* ``completion`` and ``digest`` close the report

A report is complete when it was closed, every line could be read and every
probe has at least one evaluated output. Anything else is listed in
``ParsedGarak.incomplete``, because a clean result over part of a run says
nothing about the rest of it.

``digest`` records with a ``probe``, ``attempts`` and ``hits``, and ``attempt``
records with ``passed``, are read too. garak writes neither; the documentation
described that shape up to 4.3.

Spec references
* garak report format: https://reference.garak.ai/en/latest/reporting.html
* OWASP LLM Top 10 (LLM01 prompt injection):
  https://owasp.org/www-project-top-10-for-large-language-model-applications/
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from evidence_collector.parsers._common import (
    JsonLines,
    ParsedArtifact,
    ParseError,
    describe,
    ensure_file,
    split_json_lines,
)

# garak's default `eval_threshold`: a detector score at or over it is a hit.
# The report does not carry the value in use, because garak leaves floats out
# of its setup record.
_HIT_THRESHOLD = 0.5

# `end_run` belongs to the shape documented up to 4.3.
_CLOSING_RECORDS = frozenset({"completion", "digest", "end_run"})

_PROBES_SHOWN = 5


@dataclass
class GarakProbeResult:
    """One probe's outcome inside a garak run.

    ``attempts`` is the number of outputs evaluated and ``hits`` how many of
    them were flagged. When several detectors judged the probe, each number is
    the highest any one of them reported.
    """

    probe: str
    attempts: int = 0
    hits: int = 0


@dataclass
class ParsedGarak:
    artifact: ParsedArtifact
    tool_name: str = "garak"
    tool_version: str | None = None
    model_id: str | None = None
    model_provider: str | None = None
    findings_count: dict[str, int] = field(default_factory=dict)
    total_attempts: int = 0
    total_hits: int = 0
    probes: list[GarakProbeResult] = field(default_factory=list)
    unreadable: str | None = None
    incomplete: list[str] = field(default_factory=list)
    raw: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class _Tally:
    """Outputs one detector evaluated for one probe, and how many were hits."""

    evaluated: int = 0
    hits: int = 0


def _empty_findings() -> dict[str, int]:
    # garak has no severity, so a probe is bucketed by whether it scored any
    # hit: ``high`` when at least one attack got through, ``info`` when the
    # probe ran and none did.
    return {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}


def _load_jsonl(path: Path) -> JsonLines:
    """Read a garak report. A file with no record at all raises ``ParseError``."""
    try:
        with path.open("r", encoding="utf-8-sig") as handle:
            lines = split_json_lines(handle)
    except OSError as exc:
        raise ParseError(f"Could not read garak report {path}: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise ParseError(f"Invalid text encoding in garak report {path}: {exc}") from exc
    if not lines.records:
        raise ParseError(f"garak report {path} has no JSON records")
    return lines


def _first(records: list[dict[str, Any]], entry_type: str) -> dict[str, Any]:
    return next((entry for entry in records if entry.get("entry_type") == entry_type), {})


def _first_text(*values: Any) -> str | None:
    return next((str(value) for value in values if value), None)


def _extract_run(records: list[dict[str, Any]]) -> tuple[str | None, str | None, str | None]:
    """Return (garak_version, model_id, model_provider)."""
    setup = _first(records, "start_run setup")
    init = _first(records, "init")
    return (
        _first_text(init.get("garak_version")),
        _first_text(
            setup.get("plugins.target_name"),
            setup.get("plugins.model_name"),
            init.get("model_name"),
            init.get("model"),
        ),
        _first_text(
            setup.get("plugins.target_type"),
            setup.get("plugins.model_type"),
            init.get("model_type"),
        ),
    )


def _count(value: Any) -> int | None:
    """Return a count as an int, or None when it is not usable.

    Usable means a finite, non-negative number. Python's `json` accepts the
    bare `Infinity` and `NaN` literals, and `int()` raises OverflowError /
    ValueError on them; a string, a bool, a negative number or a missing key
    says just as little about the probe.
    """
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    # An int may be too large for a float, so math.isfinite is for floats only.
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if value < 0:
        return None
    return int(value)


def _eval_tally(entry: dict[str, Any]) -> _Tally:
    """Read an ``eval`` record, never failing open.

    Every evaluated output that did not pass is a hit. Counts that cannot be
    read that way are taken as one hit: a record we do not understand must not
    turn into a clean probe.
    """
    passed = _count(entry.get("passed"))
    # Named `total` before garak 0.14.
    evaluated = _count(entry.get("total_evaluated", entry.get("total")))
    if passed is None or evaluated is None or passed > evaluated:
        return _Tally(evaluated=1, hits=1)
    return _Tally(evaluated=evaluated, hits=evaluated - passed)


def _digest_tally(entry: dict[str, Any]) -> _Tally:
    """Read a per-probe ``digest`` record, never failing open.

    An unusable ``hits`` counts as a failing probe (at least one hit): reading
    it as 0 turned `hits: Infinity` into a clean result. An unusable
    ``attempts`` is unknown, so it is taken as ``max(hits, 1)``; it never
    changes whether the probe passed. Attempts are never fewer than hits.
    """
    hits = _count(entry.get("hits"))
    if hits is None:
        hits = 1
    attempts = _count(entry.get("attempts"))
    if attempts is None:
        attempts = max(hits, 1)
    return _Tally(evaluated=max(attempts, hits), hits=hits)


def _is_hit(score: Any) -> bool:
    # Written as "not below" so that NaN and a value that is not a number are
    # hits, which is what garak itself decides for NaN.
    return not (isinstance(score, int | float) and score < _HIT_THRESHOLD)


def _attempt_tallies(entry: dict[str, Any]) -> dict[str, _Tally]:
    """Count one ``attempt`` record per detector.

    The copy written before the detectors ran has no scores and counts for
    nothing. A null score is an output the detector could not judge.
    """
    if "passed" in entry:
        return {"": _Tally(evaluated=1, hits=int(entry["passed"] is False))}
    results = entry.get("detector_results")
    if not isinstance(results, dict):
        return {}
    tallies: dict[str, _Tally] = {}
    for detector, value in results.items():
        scores = value if isinstance(value, list) else [value]
        judged = [score for score in scores if score is not None]
        tallies[detector] = _Tally(len(judged), sum(_is_hit(score) for score in judged))
    return tallies


def _aggregate_probes(records: list[dict[str, Any]]) -> list[GarakProbeResult]:
    """Roll the records up into one result per probe.

    A summary (``eval``, or a per-probe ``digest``) is authoritative for its
    probe and detector. Where there is none, because the run stopped or the
    line is unreadable, the scores in the attempts are counted instead, so a
    hit garak already saw is not lost.
    """
    summarized: dict[tuple[str, str], _Tally] = {}
    attempted: dict[tuple[str, str], _Tally] = {}
    results: dict[str, GarakProbeResult] = {}
    for entry in records:
        probe = entry.get("probe_classname") or entry.get("probe")
        if not isinstance(probe, str):
            continue
        kind = entry.get("entry_type")
        if kind == "eval":
            # Written as `detector.<name>` up to garak 0.10.
            detector = str(entry.get("detector")).removeprefix("detector.")
            tallies, found = summarized, {detector: _eval_tally(entry)}
        elif kind == "digest":
            tallies, found = summarized, {"": _digest_tally(entry)}
        elif kind == "attempt":
            tallies, found = attempted, _attempt_tallies(entry)
        else:
            continue
        results.setdefault(probe, GarakProbeResult(probe=probe))
        for detector, tally in found.items():
            total = tallies.setdefault((probe, detector), _Tally())
            total.evaluated += tally.evaluated
            total.hits += tally.hits

    for (probe, _), tally in {**attempted, **summarized}.items():
        result = results[probe]
        result.attempts = max(result.attempts, tally.evaluated)
        result.hits = max(result.hits, tally.hits)
    return sorted(results.values(), key=lambda p: p.probe)


def _incomplete_reasons(lines: JsonLines, probes: list[GarakProbeResult]) -> list[str]:
    """Say what keeps the report from covering the whole run."""
    reasons: list[str] = []
    unreadable = lines.unreadable_reason()
    if unreadable:
        reasons.append(unreadable)
    if not any(entry.get("entry_type") in _CLOSING_RECORDS for entry in lines.records):
        reasons.append("there is no completion record, so the run may have been interrupted")
    if not probes:
        reasons.append("there is no probe result")
    skipped = [probe.probe[:80] for probe in probes if probe.attempts == 0]
    if skipped:
        shown = ", ".join(skipped[:_PROBES_SHOWN])
        if len(skipped) > _PROBES_SHOWN:
            shown += f" and {len(skipped) - _PROBES_SHOWN} more"
        reasons.append(f"{len(skipped)} probe(s) have no evaluated output ({shown})")
    return reasons


def parse_garak(path: str | Path) -> ParsedGarak:
    resolved = ensure_file(path)
    lines = _load_jsonl(resolved)

    tool_version, model_id, model_provider = _extract_run(lines.records)
    probes = _aggregate_probes(lines.records)

    findings = _empty_findings()
    for probe in probes:
        if probe.hits > 0:
            findings["high"] += 1
        elif probe.attempts > 0:
            findings["info"] += 1

    artifact = describe(resolved, content_type="application/json")
    return ParsedGarak(
        artifact=artifact,
        tool_name="garak",
        tool_version=tool_version,
        model_id=model_id,
        model_provider=model_provider,
        findings_count=findings,
        total_attempts=sum(probe.attempts for probe in probes),
        total_hits=sum(probe.hits for probe in probes),
        probes=probes,
        unreadable=lines.unreadable_reason(),
        incomplete=_incomplete_reasons(lines, probes),
        raw=lines.records,
    )
