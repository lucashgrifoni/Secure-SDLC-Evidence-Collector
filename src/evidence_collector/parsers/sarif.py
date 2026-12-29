"""SARIF 2.1.0 parser.

Reads a SARIF file and emits a format-agnostic `ParsedSarif` summary that
normalizers can consume. The parser stays minimal on purpose: it does not
interpret tool-specific taxonomies, only counts and surfaces enough
metadata to build a NormalizedEvidence record.

Each result is bucketed by its effective level, resolved the way SARIF
2.1.0 section 3.27.10 says: the result's own ``level``; for a result whose
``kind`` is not ``fail``, ``none``; otherwise the ``defaultConfiguration``
level of the rule it references (``ruleIndex``/``rule.index``, then
``rule.guid``, then ``ruleId``/``rule.id``, in the driver or in the
component ``rule.toolComponent`` names by index, guid or name); otherwise
``warning``. A rule's numeric ``security-severity`` property can raise
that bucket, never lower it. Invocation overrides
(``ruleConfigurationOverrides``) are not applied.

A result whose every suppression is ``accepted`` or carries no status is
not an open finding; it is counted in ``suppressed_count`` instead. Of the
open results, ``problem_count`` leaves out those whose ``kind`` reports no
problem (``pass``, ``notApplicable``, ``informational``). The run
also records whether an invocation reported ``executionSuccessful: false``,
how many error-level tool notifications it carried, and whether it had no
``results`` array at all, which SARIF distinguishes from an empty one.
"""

from __future__ import annotations

import math
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from evidence_collector.parsers._common import (
    ParsedArtifact,
    ParseError,
    dict_list,
    read_json_artifact,
)

_SEVERITY_MAP: dict[str, str] = {
    "error": "high",
    "warning": "medium",
    "note": "low",
    "none": "info",
}
_BUCKET_RANK: dict[str, int] = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
# Result kinds other than "fail" (SARIF 3.27.9); their level defaults to none.
_NON_FAIL_KINDS = frozenset({"pass", "open", "informational", "notApplicable", "review"})
# The kinds among them that report no problem: the rule passed, did not
# apply, or only informs. "open" and "review" leave the question unanswered.
_NO_PROBLEM_KINDS = frozenset({"pass", "notApplicable", "informational"})

# CVE identifiers follow CVE-YYYY-NNNN+. We accept years 1999..2099 and
# 4+-digit sequence numbers because some scanners emit padded values.
_CVE_PATTERN = re.compile(r"\bCVE-(?:19|20)\d{2}-\d{4,7}\b", re.IGNORECASE)


@dataclass
class ParsedSarif:
    artifact: ParsedArtifact
    tool_name: str
    tool_version: str | None
    findings_count: dict[str, int] = field(default_factory=dict)
    total_findings: int = 0
    cve_ids: list[str] = field(default_factory=list)
    # Index of the SARIF ``runs[]`` entry this record came from. A merged
    # file carries one run per tool, and each is its own evidence.
    run_index: int = 0
    raw: dict[str, Any] = field(default_factory=dict)
    # Open results that can be a problem: every kind but pass, notApplicable
    # and informational. Never above ``total_findings``.
    problem_count: int = 0
    # Results whose suppressions are all accepted: reported, not open.
    suppressed_count: int = 0
    # An invocation said ``executionSuccessful: false``.
    execution_failed: bool = False
    # Error-level tool execution or configuration notifications.
    tool_error_count: int = 0
    # The run has no ``results`` array (SARIF: unknown, not zero findings).
    results_absent: bool = False
    # Results whose ``level`` is a string SARIF does not define (3.27.10).
    invalid_level_count: int = 0
    # The revisions the run says it scanned (``versionControlProvenance``), one
    # per repository. As written: they need not be git commits.
    declared_commits: list[str] = field(default_factory=list)


def _normalize_severity(raw_level: str) -> str:
    return _SEVERITY_MAP.get(raw_level.lower(), "medium")


def _valid_index(value: Any, size: int) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and 0 <= value < size:
        return value
    return None


def _guid(item: dict[str, Any]) -> str | None:
    """The ``guid`` of ``item``. Its hex digits match in either case (SARIF 2.1.0 section 3.5.3)."""
    guid = item.get("guid")
    return guid.lower() if isinstance(guid, str) else None


def _unique[T](named: Iterable[tuple[Any, T]]) -> dict[Any, T | None]:
    """Each item by its name, or ``None`` for a name that more than one item has."""
    found: dict[Any, T | None] = {}
    for name, item in named:
        if isinstance(name, str):
            found[name] = None if name in found else item
    return found


class _Component:
    """The rules of the driver or of one extension, by position, guid and id."""

    def __init__(self, component: dict[str, Any]) -> None:
        self.rules = dict_list(component.get("rules"))
        self.by_guid = _unique((_guid(rule), rule) for rule in self.rules)
        # Ids need not be unique (section 3.52.5): the first rule with an id is the one found.
        with_id = [rule for rule in self.rules if isinstance(rule.get("id"), str)]
        self.by_id = {rule["id"]: rule for rule in reversed(with_id)}


class _Rules:
    """The rules of one run. They are read once, because each result asks for its own."""

    def __init__(self, driver: dict[str, Any], extensions: list[dict[str, Any]]) -> None:
        tools = [driver, *extensions]
        components = [_Component(tool) for tool in tools]
        self._driver, *self._extensions = components
        self._by_guid = _unique(zip(map(_guid, tools), components, strict=True))
        self._by_name = _unique(zip((tool.get("name") for tool in tools), components, strict=True))

    def of(self, result: dict[str, Any]) -> dict[str, Any] | None:
        """Return the rule descriptor ``result`` references, or ``None``."""
        reference = result.get("rule")
        reference = reference if isinstance(reference, dict) else {}
        component = self._component_of(reference)
        if component is None:
            return None
        index = _valid_index(reference.get("index", result.get("ruleIndex")), len(component.rules))
        if index is not None:
            return component.rules[index]
        by_guid = component.by_guid.get(_guid(reference))
        if by_guid is not None:
            return by_guid
        rule_id = reference.get("id", result.get("ruleId"))
        return component.by_id.get(rule_id) if isinstance(rule_id, str) else None

    def _component_of(self, reference: dict[str, Any]) -> _Component | None:
        tool_component = reference.get("toolComponent")
        if not isinstance(tool_component, dict):
            return self._driver
        index = _valid_index(tool_component.get("index"), len(self._extensions))
        if index is not None:
            return self._extensions[index]
        by_guid = self._by_guid.get(_guid(tool_component))
        if by_guid is not None:
            return by_guid
        name = tool_component.get("name")
        return self._by_name.get(name) if isinstance(name, str) else None


def _components(run: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """The driver of the tool of ``run``, and its extensions."""
    tool = run.get("tool", {})
    if not isinstance(tool, dict):
        return {}, []
    driver = tool.get("driver", {})
    return driver if isinstance(driver, dict) else {}, dict_list(tool.get("extensions"))


def finding_rules(data: dict[str, Any]) -> Iterator[tuple[list[Any], list[Any]]]:
    """For each result, the ids of its rule, and what describes the rule and the result.

    A rule can have thousands of tags and of results, so what describes it is one text, made
    once and the same for all of them.
    """
    for run in dict_list(data.get("runs")):
        driver, extensions = _components(run)
        rules = _Rules(driver, extensions)
        by_id = {str(rule.get("id")): rule for rule in dict_list(driver.get("rules"))}
        texts = {
            id(rule): _text_about(rule)
            for tool in (driver, *extensions)
            for rule in dict_list(tool.get("rules"))
        }
        for result in dict_list(run.get("results")):
            [reference] = dict_list([result.get("rule")])
            rule = rules.of(result)
            # Snyk Code can give a result the index of one rule and the id of another.
            named = by_id.get(str(result.get("ruleId")), rule)
            for descriptor in dict_list([rule] if named is rule else [rule, named]):
                ids = [result.get("ruleId"), reference.get("id"), descriptor.get("id")]
                yield ids, [texts.get(id(descriptor)), *_tags_and_cwe(result)]


def _text_about(rule: dict[str, Any]) -> str:
    """The name, title, tags and CWE of ``rule``, one in each line."""
    [title] = dict_list([rule.get("shortDescription")])
    texts = [rule.get("name"), title.get("text"), *_tags_and_cwe(rule)]
    return "\n".join(text for text in texts if isinstance(text, str))


def _tags_and_cwe(item: dict[str, Any]) -> list[Any]:
    """The tags, CVE and CWE that the properties of a rule or of a result name."""
    [properties] = dict_list([item.get("properties")])
    cwe = properties.get("cwe")
    cwes = cwe if isinstance(cwe, list) else [cwe]
    return [*_candidate_strings_from_properties(properties), *cwes]


def _security_severity_bucket(rule: dict[str, Any] | None) -> str | None:
    """Bucket a rule's ``security-severity`` (0.0 to 10.0) as GitHub does."""
    properties = rule.get("properties") if rule is not None else None
    raw = properties.get("security-severity") if isinstance(properties, dict) else None
    if isinstance(raw, bool) or not isinstance(raw, (str, int, float)):
        return None
    try:
        score = float(raw)
    except ValueError:
        return None
    if not math.isfinite(score) or not 0.0 <= score <= 10.0:
        return None
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low" if score > 0.0 else "info"


def _severity_bucket(result: dict[str, Any], rules: _Rules) -> str:
    """Severity bucket of one result, from its effective SARIF level."""
    level = result.get("level")
    kind = result.get("kind")
    if isinstance(kind, str) and kind in _NON_FAIL_KINDS:
        return _normalize_severity(level if isinstance(level, str) else "none")
    rule = rules.of(result)
    if not isinstance(level, str):
        configuration = rule.get("defaultConfiguration") if rule is not None else None
        default = configuration.get("level") if isinstance(configuration, dict) else None
        level = default if isinstance(default, str) else "warning"
    bucket = _normalize_severity(level)
    security = _security_severity_bucket(rule)
    if security is not None and _BUCKET_RANK[security] > _BUCKET_RANK[bucket]:
        return security
    return bucket


def _reports_no_problem(result: dict[str, Any]) -> bool:
    """True when the result's kind says no problem was found (SARIF 3.27.9)."""
    kind = result.get("kind")
    return isinstance(kind, str) and kind in _NO_PROBLEM_KINDS


def _is_suppressed(result: dict[str, Any]) -> bool:
    """True when every suppression is accepted or has no status."""
    suppressions = result.get("suppressions")
    if not isinstance(suppressions, list) or not suppressions:
        return False
    return all(
        isinstance(item, dict) and item.get("status", "accepted") == "accepted"
        for item in suppressions
    )


def looks_like_sarif(data: Any) -> bool:
    """True for a SARIF log, given its parsed JSON.

    Cypress has a list called ``runs`` too, with neither ``tool`` nor ``results`` in it.
    A log with no run to read stays SARIF, so that the parser says what is wrong.
    """
    if not isinstance(data, dict) or "runs" not in data:
        return False
    runs = data["runs"]
    if not isinstance(runs, list) or not runs:
        return True
    return any(not isinstance(run, dict) or "tool" in run or "results" in run for run in runs)


def _invocation_signals(run: dict[str, Any]) -> tuple[bool, int]:
    """Whether an invocation failed, and how many error notifications it raised."""
    failed = False
    errors = 0
    for invocation in dict_list(run.get("invocations")):
        if invocation.get("executionSuccessful") is False:
            failed = True
        for key in ("toolExecutionNotifications", "toolConfigurationNotifications"):
            notes = dict_list(invocation.get(key))
            errors += sum(1 for note in notes if note.get("level") == "error")
    return failed, errors


def _declared_revisions(run: dict[str, Any]) -> list[str]:
    details = dict_list(run.get("versionControlProvenance"))
    revisions = [entry.get("revisionId") for entry in details]
    return [revision for revision in revisions if isinstance(revision, str) and revision]


def parse_sarifs(path: str | Path) -> list[ParsedSarif]:
    artifact, data = read_json_artifact(path, "application/sarif+json")

    runs = data.get("runs")
    if not isinstance(runs, list) or not runs:
        raise ParseError(f"SARIF file {artifact.path} has no runs")

    if not isinstance(runs[0], dict):
        raise ParseError(f"SARIF file {artifact.path} has a malformed first run")

    parsed: list[ParsedSarif] = []
    for index, run in enumerate(runs):
        if not isinstance(run, dict):
            continue
        driver, extensions = _components(run)
        tool_name = str(driver.get("name") or "unknown-sarif-tool")
        tool_version_raw = driver.get("version") or driver.get("semanticVersion")
        rules = _Rules(driver, extensions)
        execution_failed, tool_error_count = _invocation_signals(run)

        findings_count: dict[str, int] = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
        }
        total = 0
        problems = 0
        suppressed = 0
        invalid_levels = 0
        cve_ids: set[str] = set()
        results = run.get("results")
        for result in results if isinstance(results, list) else []:
            if not isinstance(result, dict):
                continue
            if _is_suppressed(result):
                suppressed += 1
                continue
            total += 1
            if not _reports_no_problem(result):
                problems += 1
            findings_count[_severity_bucket(result, rules)] += 1
            level = result.get("level")
            if isinstance(level, str) and level.lower() not in _SEVERITY_MAP:
                invalid_levels += 1
            _collect_cves_from_result(result, cve_ids)

        parsed.append(
            ParsedSarif(
                artifact=artifact,
                tool_name=tool_name,
                tool_version=str(tool_version_raw) if tool_version_raw else None,
                findings_count=findings_count,
                total_findings=total,
                cve_ids=sorted(cve_ids),
                run_index=index,
                raw=data,
                problem_count=problems,
                suppressed_count=suppressed,
                execution_failed=execution_failed,
                tool_error_count=tool_error_count,
                results_absent=not isinstance(results, list),
                invalid_level_count=invalid_levels,
                declared_commits=_declared_revisions(run),
            )
        )

    if not parsed:
        raise ParseError(f"SARIF file {artifact.path} has no usable runs")
    return parsed


def _candidate_strings_from_properties(properties: Any) -> list[str]:
    """Pull every plausibly CVE-bearing string out of a SARIF properties bag."""
    if not isinstance(properties, dict):
        return []
    out: list[str] = []
    tags = properties.get("tags")
    if isinstance(tags, list):
        out.extend(str(tag) for tag in tags if isinstance(tag, str))
    for key in ("cve", "cveId", "cveID"):
        value = properties.get(key)
        if isinstance(value, str):
            out.append(value)
        elif isinstance(value, list):
            out.extend(str(v) for v in value if isinstance(v, str))
    return out


def _candidate_strings_from_result(result: dict[str, Any]) -> list[str]:
    """Collect all SARIF-result strings that may contain a CVE identifier."""
    out: list[str] = []
    rule_id = result.get("ruleId")
    if isinstance(rule_id, str):
        out.append(rule_id)
    out.extend(_candidate_strings_from_properties(result.get("properties")))
    message = result.get("message")
    if isinstance(message, dict):
        text = message.get("text")
        if isinstance(text, str):
            out.append(text)
    return out


def _collect_cves_from_result(result: dict[str, Any], sink: set[str]) -> None:
    """Mine CVE identifiers from a single SARIF result.

    Scanners encode CVEs in several places: ``ruleId`` (e.g. Trivy uses
    ``CVE-2023-1234`` as the rule id), ``properties.tags``,
    ``properties.cve`` / ``cveId``, and free-text in ``message.text``.
    ``sink`` is a set so duplicates across these sites are de-duped
    automatically.
    """
    for candidate in _candidate_strings_from_result(result):
        for match in _CVE_PATTERN.findall(candidate):
            sink.add(match.upper())


def parse_sarif(path: str | Path) -> ParsedSarif:
    """Return the first run of ``path``.

    Convenience wrapper for single-run callers and tests; the collector uses
    :func:`parse_sarifs` so a merged file does not lose every run after the
    first.
    """
    return parse_sarifs(path)[0]
