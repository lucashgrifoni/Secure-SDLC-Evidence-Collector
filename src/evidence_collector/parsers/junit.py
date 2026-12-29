"""JUnit XML parser.

Reads standard JUnit XML (both a single `testsuite` root and a `testsuites`
root containing multiple suites) and returns aggregated counters.

Each count is the larger of the suite attribute (a negative value reads as
0) and the number of matching ``<testcase>`` elements under the suite,
nested suites included. Suite attributes are optional, and reading only
them let a failing test case vanish when a reporter left them out.

XML safety: parsing is delegated to `defusedxml`, which hardens against
billion-laughs, quadratic-blowup, and external entity expansion. The stdlib
`xml.etree.ElementTree` is kept only for its element API (`Element`) — it
never performs parsing here.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Element and ParseError are used only for typing and exception handling.
# All parsing is delegated to defusedxml below.
from xml.etree.ElementTree import (  # nosemgrep: python.lang.security.use-defused-xml.use-defused-xml
    Element,  # nosec B405 - type only
)
from xml.etree.ElementTree import (  # nosemgrep: python.lang.security.use-defused-xml.use-defused-xml
    ParseError as StdParseError,  # nosec B405 - exception only
)

from defusedxml import ElementTree as SafeET
from defusedxml.common import DefusedXmlException

from evidence_collector.parsers._common import (
    ParsedArtifact,
    ParseError,
    UnrecognizedFormatError,
    read_artifact,
)

# Trivy writes "[HIGH] CVE-2018-18074" as the name of a case.
_SEVERITY = re.compile(r"^\[[A-Z]+\] ")


@dataclass
class ParsedJUnit:
    artifact: ParsedArtifact
    total: int
    failures: int
    errors: int
    skipped: int
    time_seconds: float
    suite_name: str | None
    # Count attributes that are not whole numbers, as attribute='value'.
    unreadable_counts: list[str] = field(default_factory=list)


def _parse_int(value: str | None, default: int = 0) -> int:
    if value is None:
        return default
    try:
        return int(value)
    except ValueError:
        return default


def _is_int(value: str) -> bool:
    try:
        int(value)
    except ValueError:
        return False
    return True


def _count(suite: Element, attribute: str, child: str | None, unreadable: list[str]) -> int:
    """The larger of a suite attribute and the matching test cases under it.

    An attribute that is not a whole number is noted in `unreadable` and
    read as 0, so the test cases decide the count.
    """
    raw = suite.get(attribute)
    if raw is not None and not _is_int(raw):
        unreadable.append(f"{attribute}={raw!r}")
    declared = max(_parse_int(raw), 0)
    cases = suite.iter("testcase")
    observed = sum(1 for case in cases if child is None or case.find(child) is not None)
    return max(declared, observed)


def _parse_float(value: str | None, default: float = 0.0) -> float:
    # JUnit `time` values are wall-clock seconds — reject anything that
    # is non-finite (`nan`, `inf`, `-inf`) or negative. A producer that
    # emits those is broken; treating it as the default is safer than
    # propagating nonsense into downstream coverage/score calculations.
    if value is None:
        return default
    try:
        parsed = float(value)
    except ValueError:
        return default
    import math

    if not math.isfinite(parsed) or parsed < 0.0:
        return default
    return parsed


def _parse_root(content: bytes, path: Path) -> Element:
    try:
        root = SafeET.fromstring(content)
    except StdParseError as exc:
        raise ParseError(f"Invalid JUnit XML in {path}: {exc}") from exc
    except DefusedXmlException as exc:
        # This is the XXE guard doing its job — and it took the whole run down
        # with it. `defusedxml` raises EntitiesForbidden / DTDForbidden /
        # ExternalReferenceForbidden, none of which is a ParseError or an
        # OSError, so it escaped the collector's guard: one hostile or merely
        # DTD-using JUnit file discarded every other artifact in the directory.
        # A blocked document is a rejected input, which is exactly what
        # ParseError means.
        raise ParseError(f"Unsafe XML construct rejected in {path}: {exc}") from exc
    except RecursionError as exc:
        raise ParseError(f"XML in {path} is nested too deeply to parse") from exc
    except (ValueError, LookupError) as exc:
        # The XML declaration picks the decoder. pyexpat raises a bare
        # ValueError for a multi-byte encoding it cannot handle (Shift_JIS)
        # and the codec lookup raises LookupError for a name Python does not
        # know (windows-31j). Neither is a ParseError, so one such file ended
        # the whole run instead of being recorded against its path.
        raise ParseError(f"Unsupported XML encoding in {path}: {exc}") from exc
    if not isinstance(root, Element):
        raise ParseError(f"Unexpected XML root object in {path}: {type(root).__name__}")
    return root


def finding_rules(content: bytes, path: Path) -> Iterator[tuple[list[Any], list[Any]]]:
    """For each case that failed, the id of its rule and what describes it.

    Scanners write a finding as a failed case and name the case after the rule. gosec
    names the suite after it.
    """
    for suite in _parse_root(content, path).iter():
        for case in suite.findall("testcase"):
            rule_id = _SEVERITY.sub("", case.get("name", ""))
            names = [suite.get("name"), case.get("classname")]
            for failure in (*case.findall("failure"), *case.findall("error")):
                yield [rule_id], [*names, failure.get("type"), failure.get("message")]


def parse_junit(path: str | Path) -> ParsedJUnit:
    artifact, content = read_artifact(path, "application/xml")
    root = _parse_root(content, artifact.path)

    if root.tag == "testsuites":
        suites = list(root.findall("testsuite"))
        suite_name = root.get("name")
    elif root.tag == "testsuite":
        suites = [root]
        suite_name = root.get("name")
    else:
        reason = f"Unexpected JUnit root element <{root.tag}> in {artifact.path}"
        if root.tag.rpartition("}")[2] in {"testsuites", "testsuite"}:
            raise ParseError(f"{reason}: a test report in an XML namespace is not read")
        raise UnrecognizedFormatError(reason)

    total = 0
    failures = 0
    errors = 0
    skipped = 0
    time_seconds = 0.0
    unreadable: list[str] = []
    for suite in suites:
        total += _count(suite, "tests", None, unreadable)
        failures += _count(suite, "failures", "failure", unreadable)
        errors += _count(suite, "errors", "error", unreadable)
        skipped_attribute = "skipped" if suite.get("skipped") else "skip"
        skipped += _count(suite, skipped_attribute, "skipped", unreadable)
        time_seconds += _parse_float(suite.get("time"))

    if total == 0 and not suites:
        raise ParseError(f"JUnit file {artifact.path} contained no test suites")

    return ParsedJUnit(
        artifact=artifact,
        total=total,
        failures=failures,
        errors=errors,
        skipped=skipped,
        time_seconds=time_seconds,
        suite_name=suite_name,
        unreadable_counts=unreadable,
    )
