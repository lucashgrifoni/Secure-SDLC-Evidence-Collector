"""The recorded SHA-256 is of the bytes that produced the verdict."""

from __future__ import annotations

import builtins
import hashlib
import io
import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

from evidence_collector import parsers
from evidence_collector.parsers import _common
from evidence_collector.parsers._common import (
    MAX_INPUT_BYTES,
    ParseError,
    describe,
    read_artifact,
)

REAL = Path("tests/fixtures/real")
SAMPLE = Path("examples/sample_release")
SARIF = '{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"semgrep"}},"results":[]}]}'


def _statement(predicate_type: str, predicate: dict[str, Any]) -> str:
    return json.dumps(
        {
            "_type": "https://in-toto.io/Statement/v1",
            "predicateType": predicate_type,
            "subject": [{"name": "a.whl", "digest": {"sha256": "a" * 64}}],
            "predicate": predicate,
        }
    )


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _accepted() -> dict[str, tuple[str, str]]:
    """One accepted document per parser, as (file name, content)."""
    build = {
        "buildDefinition": {"buildType": "https://example.com/build"},
        "runDetails": {"builder": {"id": "https://example.com/builder"}},
    }
    summary = {
        "verifier": {"id": "https://example.com/verifier"},
        "resourceUri": "pkg:pypi/a@1",
        "policy": {"uri": "https://example.com/policy"},
        "verificationResult": "PASSED",
        "verifiedLevels": ["SLSA_BUILD_LEVEL_3"],
    }
    inspect_log = {
        "version": 2,
        "status": "success",
        "eval": {"task": "t", "model": "m"},
        "results": {"scores": []},
    }
    promptfoo = {
        "evalId": "e",
        "results": {
            "version": 3,
            "stats": {"successes": 0, "failures": 0, "errors": 0},
            "results": [],
        },
    }
    waiver = _text(SAMPLE / "exceptions" / "EXC-2026-DEMO-001.yaml")
    attestation = "evidence_type: threat_model\nproducer: team\nsubject_ref: app\n"
    croissant = {"@type": "sc:Dataset", "conformsTo": "http://mlcommons.org/croissant/1.0"}
    other = _statement("https://example.com/predicate/v1", {})
    provenance = _statement("https://slsa.dev/provenance/v1", build)
    release = _statement("https://in-toto.io/attestation/release/v0.1", {"purl": "pkg:a/a@1"})
    npm = {"attestations": [{"predicateType": "https://slsa.dev/provenance/v1", "bundle": {}}]}
    return {
        "parse_attestation": ("a.yaml", attestation),
        "parse_croissant": ("c.json", json.dumps(croissant)),
        "parse_exception": ("e.yaml", waiver),
        "parse_garak": ("g.jsonl", _text(REAL / "garak" / "clean.report.jsonl")),
        "parse_gitlab_security_report": (
            "gl.json",
            _text(REAL / "gitlab" / "gl-sast-report-clean.json"),
        ),
        "parse_inspect_eval": ("i.json", json.dumps(inspect_log)),
        "parse_intoto_statement": ("s.json", other),
        "parse_intoto_statements": ("s.json", other),
        "parse_junit": ("j.xml", '<testsuite tests="1"><testcase name="t"/></testsuite>'),
        "parse_lm_eval": ("l.json", '{"results": {"t": {"acc": 1.0}}, "versions": {"t": 1}}'),
        "parse_model_card": ("m.json", '{"model_name": "m", "license": "mit"}'),
        "parse_osv": ("o.json", '{"results": []}'),
        "parse_promptfoo": ("p.json", json.dumps(promptfoo)),
        "parse_provenance": ("p.json", provenance),
        "parse_provenances": ("p.json", provenance),
        "parse_registry_attestation": ("n.json", json.dumps(npm)),
        "parse_release_attestation": ("r.json", release),
        "parse_release_attestations": ("r.json", release),
        "parse_sarif": ("s.sarif", SARIF),
        "parse_sarifs": ("s.sarif", SARIF),
        "parse_sbom": ("b.json", _text(SAMPLE / "artifacts" / "sbom.cdx.json")),
        "parse_trivy_json": ("t.json", _text(REAL / "trivy" / "clean.json")),
        "parse_vsa": ("v.json", _statement("https://slsa.dev/verification_summary/v1", summary)),
        "parse_zap": ("z.json", _text(SAMPLE / "artifacts" / "zap-baseline.json")),
    }


ACCEPTED = _accepted()


def _reads(path: Path, action: Callable[[], Any]) -> int:
    """How many times ``action`` opens ``path``, through either spelling of open."""
    reads = 0
    builtin_open, path_open = builtins.open, Path.open

    def counting_builtin(file: Any, *args: Any, **kwargs: Any) -> Any:
        nonlocal reads
        reads += str(file) == str(path)
        return builtin_open(file, *args, **kwargs)

    def counting_path(self: Path, *args: Any, **kwargs: Any) -> Any:
        nonlocal reads
        reads += str(self) == str(path)
        return path_open(self, *args, **kwargs)

    with (
        mock.patch.object(builtins, "open", counting_builtin),
        mock.patch.object(Path, "open", counting_path),
    ):
        action()
    return reads


def test_every_parser_has_a_document() -> None:
    assert set(ACCEPTED) == {name for name in parsers.__all__ if name.startswith("parse_")}


@pytest.mark.parametrize("name", sorted(ACCEPTED))
def test_a_parser_opens_its_file_once(tmp_path: Path, name: str) -> None:
    file_name, content = ACCEPTED[name]
    path = tmp_path / file_name
    path.write_text(content, encoding="utf-8")
    parse = getattr(parsers, name)
    assert _reads(path, lambda: parse(path)) == 1


@pytest.mark.parametrize("name", sorted(set(ACCEPTED) - {"parse_exception"}))
def test_the_hash_and_the_size_are_of_the_file(tmp_path: Path, name: str) -> None:
    file_name, content = ACCEPTED[name]
    path = tmp_path / file_name
    path.write_text(content, encoding="utf-8")
    result = getattr(parsers, name)(path)
    parsed = result[0] if isinstance(result, list) else result
    written = path.read_bytes()
    assert parsed.artifact.path == path
    assert parsed.artifact.size_bytes == len(written)
    assert parsed.artifact.integrity_hash == f"sha256:{hashlib.sha256(written).hexdigest()}"


def test_a_file_rewritten_after_it_was_read_keeps_the_hash_of_what_was_read(
    tmp_path: Path,
) -> None:
    # A scanner still writing into the folder. The findings below come from
    # the clean version, so the hash must be of the clean version too.
    clean = SARIF.encode()
    failing = SARIF.replace('"results":[]', '"results":[{"level":"error"}]').encode()
    path = tmp_path / "scan.sarif"
    path.write_bytes(clean)
    path_open = Path.open

    def open_then_rewrite(self: Path, *args: Any, **kwargs: Any) -> Any:
        handle = path_open(self, *args, **kwargs)
        if self == path:
            stream = io.BytesIO(handle.read()) if "b" in args[0] else io.StringIO(handle.read())
            handle.close()
            with path_open(self, "wb") as writer:
                writer.write(failing)
            return stream
        return handle

    with mock.patch.object(Path, "open", open_then_rewrite):
        parsed = parsers.parse_sarif(path)
    assert parsed.total_findings == 0
    assert parsed.artifact.integrity_hash == f"sha256:{hashlib.sha256(clean).hexdigest()}"


def test_a_file_that_grows_past_the_cap_while_it_is_read_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "growing.json"
    path.write_text("{}", encoding="utf-8")
    path_open = Path.open

    def grow_then_open(self: Path, *args: Any, **kwargs: Any) -> Any:
        if self == path:
            os.truncate(path, MAX_INPUT_BYTES + 1)
        return path_open(self, *args, **kwargs)

    with (
        mock.patch.object(Path, "open", grow_then_open),
        pytest.raises(ParseError, match="safety cap"),
    ):
        read_artifact(path, "application/json")


def test_describe_takes_a_file_of_any_size(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A plugin that reads a larger file on its own can still describe it."""
    path = tmp_path / "large.txt"
    path.write_bytes(b"12345")
    monkeypatch.setattr(_common, "MAX_INPUT_BYTES", 4)
    artifact = describe(path, "text/plain")
    assert artifact.size_bytes == 5
    assert artifact.integrity_hash == f"sha256:{hashlib.sha256(b'12345').hexdigest()}"
