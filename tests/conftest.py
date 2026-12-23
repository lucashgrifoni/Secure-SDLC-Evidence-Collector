"""Shared test fixtures."""

from __future__ import annotations

import sys
import unicodedata
from collections.abc import Callable
from pathlib import Path

import pytest

from evidence_collector.domain.enums import (
    ConfidenceLevel,
    EvidenceStatus,
    EvidenceType,
    SubjectType,
)
from evidence_collector.domain.models import (
    Application,
    EvidenceSource,
    NormalizedEvidence,
    ReleaseContext,
)

Cli = Callable[..., tuple[int, str, str]]


def unsafe_characters(text: str) -> set[str]:
    """The characters of ``text`` that act on a terminal, by their Unicode properties.

    Controls except the tab, line and paragraph separators, the marks that embed,
    override or isolate a direction, and half of a surrogate pair, which ends the
    command when it is printed.
    """
    marks = {"LRE", "RLE", "LRO", "RLO", "PDF", "LRI", "RLI", "FSI", "PDI"}
    return {
        char
        for char in set(text) - {"\t"}
        if unicodedata.category(char) in {"Cc", "Cs", "Zl", "Zp"}
        or unicodedata.bidirectional(char) in marks
    }


@pytest.fixture
def cli(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Cli:
    """Run the console script in this process and return exit code, stdout and stderr.

    `main` maps failures to exit codes, and Typer's `CliRunner` never executes it.
    The white space of stderr is collapsed, so a wrapped line can be searched.
    """
    from evidence_collector.cli import main as cli_main
    from evidence_collector.cli._state import set_json_logs

    monkeypatch.setenv("COLUMNS", "300")
    monkeypatch.delenv("SDLC_JSON_LOGS", raising=False)

    def run(*args: str | Path) -> tuple[int, str, str]:
        monkeypatch.setattr(sys, "argv", ["sdlc-evidence", *map(str, args)])
        with pytest.raises(SystemExit) as stopped:
            cli_main.main()
        captured = capsys.readouterr()
        code = stopped.value.code
        assert isinstance(code, int)
        set_json_logs(False)
        return code, captured.out, " ".join(captured.err.split())

    return run


@pytest.fixture
def sample_commit_sha() -> str:
    return "abc123def4567890"


@pytest.fixture
def sample_release(sample_commit_sha: str) -> ReleaseContext:
    return ReleaseContext(
        release_id="2026.04.10",
        commit_sha=sample_commit_sha,
        branch="main",
        pipeline_run_id="gha-93821",
        build_id="build-2041",
        artifact_digest="sha256:0123456789abcdef0123456789abcdef",
        tag="v2026.04.10",
    )


@pytest.fixture
def sample_application() -> Application:
    return Application(
        name="payments-api",
        repository="acme/payments-api",
        environment="production",
        owner_team="payments-core",
    )


@pytest.fixture
def sample_evidence_source() -> EvidenceSource:
    return EvidenceSource(name="semgrep", kind="sarif", version="1.70.0")


@pytest.fixture
def sample_evidence(
    sample_release: ReleaseContext, sample_evidence_source: EvidenceSource
) -> NormalizedEvidence:
    return NormalizedEvidence(
        evidence_id="ev-001",
        evidence_type=EvidenceType.SAST_SCAN,
        source=sample_evidence_source,
        producer="semgrep",
        subject_type=SubjectType.COMMIT,
        subject_ref=sample_release.commit_sha,
        status=EvidenceStatus.PASSED,
        confidence=ConfidenceLevel.HIGH,
        release_id=sample_release.release_id,
        commit_sha=sample_release.commit_sha,
        summary="No high/critical findings",
    )


@pytest.fixture
def fixtures_root() -> Path:
    return Path(__file__).resolve().parent / "fixtures"


@pytest.fixture
def sample_release_root() -> Path:
    return Path(__file__).resolve().parent.parent / "examples" / "sample_release"
