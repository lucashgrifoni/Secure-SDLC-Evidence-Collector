"""A report with thousands of entries is read in a time that follows its size.

Three readers searched a list once for each entry, so a report of 1 MB took from seconds
to more than a minute.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from evidence_collector.parsers import parse_gitlab_security_report, parse_sarif, parse_vsa

_RULES = 20_000
_ITEMS = 100_000


def _read_quickly[T](read: Callable[[Path], T], tmp_path: Path, payload: dict[str, Any]) -> T:
    path = tmp_path / "report.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    start = time.perf_counter()
    parsed = read(path)
    assert time.perf_counter() - start < 5
    return parsed


@pytest.mark.parametrize(
    "reference",
    [
        {"ruleIndex": _RULES - 1},
        {"ruleId": f"r{_RULES - 1}"},
        {"rule": {"guid": f"G{_RULES - 1}"}},
        {"rule": {"id": "r0", "toolComponent": {"name": f"e{_RULES - 1}"}}},
        {"rule": {"id": "r0", "toolComponent": {"guid": f"G{_RULES - 1}"}}},
    ],
    ids=["index", "id", "guid", "extension-name", "extension-guid"],
)
def test_sarif_results_find_their_rule_among_thousands(
    tmp_path: Path, reference: dict[str, Any]
) -> None:
    def rule(number: int, severity: str) -> dict[str, Any]:
        properties = {"security-severity": severity}
        return {"id": f"r{number}", "guid": f"g{number}", "properties": properties}

    severities = ["1.0"] * (_RULES - 1) + ["9.5"]
    driver = {"name": "Tool", "rules": [rule(n, severity) for n, severity in enumerate(severities)]}
    extensions = [
        {"name": f"e{n}", "guid": f"g{n}", "rules": [rule(0, severity)]}
        for n, severity in enumerate(severities)
    ]
    run = {"tool": {"driver": driver, "extensions": extensions}, "results": [reference] * _RULES}

    parsed = _read_quickly(parse_sarif, tmp_path, {"version": "2.1.0", "runs": [run]})

    assert parsed.findings_count["critical"] == _RULES


def test_gitlab_report_with_thousands_of_cves(tmp_path: Path) -> None:
    cve_ids = [f"CVE-2026-{number}" for number in range(_ITEMS)]
    identifiers = [{"type": "cve", "value": cve_id} for cve_id in cve_ids]
    report = {
        "version": "15.0.0",
        "scan": {"type": "dependency_scanning"},
        "vulnerabilities": [{"severity": "High", "identifiers": identifiers}],
    }

    parsed = _read_quickly(parse_gitlab_security_report, tmp_path, report)

    assert parsed.cve_ids == cve_ids


def test_source_vsa_with_thousands_of_refs(tmp_path: Path) -> None:
    refs = [f"refs/tags/v{number}" for number in range(_ITEMS)]
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": "https://slsa.dev/verification_summary/v1",
        "subject": [{"name": "app", "annotations": {"sourceRefs": refs}}],
        "predicate": {
            "verifier": {"id": "https://example.com/verifier"},
            "timeVerified": "2026-12-01T00:00:00Z",
            "resourceUri": "git+https://github.com/acme/app",
            "policy": {"uri": "https://example.com/policy"},
            "verificationResult": "PASSED",
            "verifiedLevels": ["SLSA_SOURCE_LEVEL_3"],
        },
    }

    parsed = _read_quickly(parse_vsa, tmp_path, statement)

    assert parsed.source_refs == refs
