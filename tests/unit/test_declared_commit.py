"""A file that says it was made for another commit is named, and stays evidence.

Some formats record the commit they describe: SARIF
(``versionControlProvenance``, which GitHub adds to every analysis it returns),
Trivy's native JSON (``Metadata.Commit``) and SLSA provenance (the source
commit among its dependencies), also when a package registry or the GitHub API
returns it inside a list. A scan of last month's commit read exactly like
a scan of the release. The record now says which commit the file names, and the
run warns about it. The status and the verdict stay as they are: ``evaluate``
lowers a ``ready`` verdict for evidence *collected* for another release, and
doing the same here would change the verdict of input accepted today.
"""

from __future__ import annotations

import base64
import copy
import json
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from evidence_collector.cli.main import app
from evidence_collector.collectors.local import LocalArtifactCollector, LocalCollectionReport
from evidence_collector.domain.models import NormalizedEvidence, ReleaseContext

_REAL = Path(__file__).resolve().parents[1] / "fixtures" / "real"
_RELEASE_COMMIT = "abcdef1234567890"

_SARIF_COMMIT = "1c79bbd700e4bf93ddf0efb01aa90b12a94a0203"
_TRIVY_COMMIT = "1f1e10e1a204f7f5752ac0e964f04aacf09700f3"
_SOURCE_COMMIT = "14251e8fa86c80e6e65d1b232c9bada9b5b6c989"


def _sarif() -> dict[str, Any]:
    text = (_REAL / "github-code-scanning" / "trivy.sarif").read_text(encoding="utf-8")
    data: dict[str, Any] = json.loads(text)
    return data


def _trivy() -> dict[str, Any]:
    text = (_REAL / "trivy" / "git-repository.json").read_text(encoding="utf-8")
    data: dict[str, Any] = json.loads(text)
    return data


def _provenance(**predicate: Any) -> dict[str, Any]:
    """The shape `gh attestation download` returns for a release of this project."""
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "demo-1.0.0-py3-none-any.whl", "digest": {"sha256": "ab" * 32}}],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://actions.github.io/buildtypes/workflow/v1",
                "externalParameters": {
                    "workflow": {
                        "ref": "refs/tags/v1.0.0",
                        "repository": "https://github.com/acme/demo",
                        "path": ".github/workflows/publish.yml",
                    }
                },
                "resolvedDependencies": [
                    {
                        "uri": "git+https://github.com/acme/demo@refs/tags/v1.0.0",
                        "digest": {"gitCommit": _SOURCE_COMMIT},
                    }
                ],
            },
            "runDetails": {
                "builder": {
                    "id": "https://github.com/acme/demo/.github/workflows/publish.yml@refs/tags/v1"
                }
            },
            **predicate,
        },
    }


def _provenance_v02(material: dict[str, Any]) -> dict[str, Any]:
    return {
        "_type": "https://in-toto.io/Statement/v0.1",
        "subject": [{"name": "demo-1.0.0.tgz", "digest": {"sha256": "ab" * 32}}],
        "predicateType": "https://slsa.dev/provenance/v0.2",
        "predicate": {
            "builder": {"id": "https://github.com/actions/runner"},
            "buildType": "https://github.com/npm/cli/gha/v2",
            "materials": [material],
        },
    }


def _github_attestations(statement: dict[str, Any]) -> dict[str, Any]:
    """What GitHub's attestations API returns: Sigstore bundles in a list."""
    payload = base64.b64encode(json.dumps(statement).encode()).decode()
    envelope = {"payloadType": "application/vnd.in-toto+json", "payload": payload, "signatures": []}
    return {"attestations": [{"bundle": {"dsseEnvelope": envelope}}]}


def _pypi_provenance(statement: dict[str, Any]) -> dict[str, Any]:
    """What PyPI's Integrity API returns (PEP 740), with provenance next to the publication."""
    publication = {
        "predicateType": "https://docs.pypi.org/attestations/publish/v1",
        "predicate": None,
    }
    envelopes = [
        {"statement": base64.b64encode(json.dumps(s).encode()).decode(), "signature": ""}
        for s in (publication, statement)
    ]
    attestations = [{"version": 1, "envelope": envelope} for envelope in envelopes]
    return {"version": 1, "attestation_bundles": [{"attestations": attestations}]}


def _replacing(document: dict[str, Any], commit: str) -> Callable[[str], dict[str, Any]]:
    text = json.dumps(document)
    return lambda other: json.loads(text.replace(commit, other))


_V1 = _replacing(_provenance(), _SOURCE_COMMIT)

# File name, the document for a given commit, and the commit it names as captured.
_FILES: dict[str, tuple[str, Callable[[str], dict[str, Any]], str]] = {
    "sarif": ("trivy.sarif", _replacing(_sarif(), _SARIF_COMMIT), _SARIF_COMMIT),
    "trivy-json": ("trivy.json", _replacing(_trivy(), _TRIVY_COMMIT), _TRIVY_COMMIT),
    "provenance-v1": ("provenance.json", _V1, _SOURCE_COMMIT),
    "provenance-v0.2": (
        "provenance.json",
        _replacing(
            _provenance_v02(
                {"uri": "git+https://github.com/acme/demo@v1", "digest": {"sha1": _SOURCE_COMMIT}}
            ),
            _SOURCE_COMMIT,
        ),
        _SOURCE_COMMIT,
    ),
    "github-attestations": (
        "attestations.json",
        lambda commit: _github_attestations(_V1(commit)),
        _SOURCE_COMMIT,
    ),
    "pypi-provenance": (
        "pypi.json",
        lambda commit: _pypi_provenance(_V1(commit)),
        _SOURCE_COMMIT,
    ),
}


def _report(folder: Path, document: Any, commit: str, name: str) -> LocalCollectionReport:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / name).write_text(json.dumps(document), encoding="utf-8")
    release = ReleaseContext(release_id="2026.04.10", commit_sha=commit)
    return LocalArtifactCollector(release, artifacts_dirs=[folder]).collect()


def _collect(folder: Path, document: Any, commit: str, name: str) -> list[NormalizedEvidence]:
    report = _report(folder, document, commit, name)
    assert report.errors == []
    assert report.ignored == []
    return report.evidence


@pytest.mark.parametrize("kind", sorted(_FILES))
def test_the_record_names_the_commit_the_file_was_made_for(kind: str, tmp_path: Path) -> None:
    name, document, declared = _FILES[kind]

    (evidence,) = _collect(tmp_path / "a", document(declared), _RELEASE_COMMIT, name)

    assert evidence.metadata["declared_commits"] == [declared]
    assert evidence.metadata["release_commit_match"] is False
    assert evidence.summary is not None
    assert (
        f"made for commit {declared}, not the release commit {_RELEASE_COMMIT}" in evidence.summary
    )


@pytest.mark.parametrize("kind", sorted(_FILES))
@pytest.mark.parametrize("length", [40, 7])
def test_a_file_made_for_the_release_commit_keeps_its_exact_record(
    kind: str, length: int, tmp_path: Path
) -> None:
    """The release can name its commit in short form, as `git log --oneline` prints it."""
    name, document, declared = _FILES[kind]

    (evidence,) = _collect(tmp_path / "a", document(declared), declared[:length], name)
    (plain,) = _collect(tmp_path / "b", document(""), declared[:length], name)

    assert evidence.metadata == plain.metadata
    assert evidence.summary == plain.summary


@pytest.mark.parametrize("kind", sorted(_FILES))
def test_another_commit_changes_neither_status_nor_confidence(kind: str, tmp_path: Path) -> None:
    name, document, declared = _FILES[kind]

    (other,) = _collect(tmp_path / "a", document(declared), _RELEASE_COMMIT, name)
    (same,) = _collect(tmp_path / "b", document(declared), declared, name)

    assert (other.status, other.confidence) == (same.status, same.confidence)
    assert other.commit_sha == _RELEASE_COMMIT


def test_a_scan_of_several_repositories_matches_through_any_of_them(tmp_path: Path) -> None:
    document = _sarif()
    document["runs"][0]["versionControlProvenance"].append(
        {"repositoryUri": "https://github.com/acme/demo", "revisionId": _RELEASE_COMMIT}
    )

    (evidence,) = _collect(tmp_path, document, _RELEASE_COMMIT, "trivy.sarif")

    assert "release_commit_match" not in evidence.metadata


def test_each_run_of_a_merged_sarif_file_is_compared_on_its_own(tmp_path: Path) -> None:
    document = _sarif()
    current = copy.deepcopy(document["runs"][0])
    current["tool"]["driver"]["name"] = "Semgrep OSS"
    current["versionControlProvenance"][0]["revisionId"] = _RELEASE_COMMIT
    document["runs"].append(current)

    evidence = _collect(tmp_path, document, _RELEASE_COMMIT, "merged.sarif")

    assert {e.producer: e.metadata.get("release_commit_match") for e in evidence} == {
        "Trivy": False,
        "Semgrep OSS": None,
    }


@pytest.mark.parametrize(
    "value",
    [
        None,
        "not a list",
        [],
        [None, 7, "x"],
        [{}],
        [{"revisionId": None}],
        [{"revisionId": 1234567}],
        [{"revisionId": ""}],
        # Revision numbers of other systems cannot be compared with a git commit.
        [{"revisionId": "r40213"}],
        [{"revisionId": "4021"}],
        [{"revisionId": "$/Main;C1204"}],
    ],
)
def test_a_revision_that_is_not_a_commit_is_left_alone(value: Any, tmp_path: Path) -> None:
    document = _sarif()
    document["runs"][0]["versionControlProvenance"] = value

    (evidence,) = _collect(tmp_path, document, _RELEASE_COMMIT, "trivy.sarif")

    assert evidence.metadata == {}


def _clean_trivy(commit: str, shape: str) -> dict[str, Any]:
    """A report with no finding: Trivy leaves ``Results`` out, or lists what it scanned."""
    document: dict[str, Any] = _replacing(_trivy(), _TRIVY_COMMIT)(commit)
    results = document.pop("Results")
    if shape == "clean targets":
        document["Results"] = [{**results[0], "Misconfigurations": []}]
    return document


@pytest.mark.parametrize("shape", ["no results", "clean targets"])
def test_a_clean_trivy_report_of_another_commit_is_a_collection_error(
    shape: str, tmp_path: Path
) -> None:
    """It gives no evidence, so there is no record to name the commit in."""
    report = _report(tmp_path, _clean_trivy(_TRIVY_COMMIT, shape), _RELEASE_COMMIT, "trivy.json")

    assert report.evidence == []
    assert [(e.path.name, e.reason) for e in report.errors] == [
        (
            "trivy.json",
            f"No findings, so no evidence, and made for commit {_TRIVY_COMMIT}, "
            f"not the release commit {_RELEASE_COMMIT}",
        )
    ]


@pytest.mark.parametrize("shape", ["no results", "clean targets"])
@pytest.mark.parametrize("commit", [_RELEASE_COMMIT, "", "not a commit"])
def test_a_clean_trivy_report_of_this_commit_or_of_none_is_no_error(
    commit: str, shape: str, tmp_path: Path
) -> None:
    report = _report(tmp_path, _clean_trivy(commit, shape), _RELEASE_COMMIT, "trivy.json")

    assert (report.evidence, report.errors, report.ignored) == ([], [], [])


def test_several_attestations_of_one_commit_name_it_once(tmp_path: Path) -> None:
    document = _github_attestations(_V1(_SOURCE_COMMIT))
    document["attestations"] *= 3

    (evidence,) = _collect(tmp_path, document, _RELEASE_COMMIT, "attestations.json")

    assert evidence.metadata["attestation_count"] == 3
    assert evidence.metadata["declared_commits"] == [_SOURCE_COMMIT]


@pytest.mark.parametrize("metadata", [None, "x", [], {}, {"Commit": None}, {"Commit": 7}])
def test_a_trivy_report_without_a_commit_is_left_alone(metadata: Any, tmp_path: Path) -> None:
    document = _trivy()
    document["Metadata"] = metadata

    (evidence,) = _collect(tmp_path, document, _RELEASE_COMMIT, "trivy.json")

    assert "declared_commits" not in evidence.metadata


@pytest.mark.parametrize(
    "document",
    [
        # An image or an archive has a digest, not a commit.
        _provenance_v02({"uri": "pkg:docker/python@3.12", "digest": {"sha256": "ab" * 32}}),
        _provenance_v02({"uri": "https://example.org/a.tgz", "digest": {"sha1": _SOURCE_COMMIT}}),
        _provenance_v02({"uri": "git+https://github.com/acme/demo", "digest": "x"}),
        _provenance_v02({"digest": {"sha1": _SOURCE_COMMIT}}),
        _provenance(buildDefinition={"buildType": "https://example.org/b", "materials": 7}),
        _provenance(
            buildDefinition={"buildType": "https://example.org/b", "resolvedDependencies": ["x"]}
        ),
    ],
)
def test_provenance_that_names_no_source_commit_is_left_alone(
    document: dict[str, Any], tmp_path: Path
) -> None:
    (evidence,) = _collect(tmp_path, document, _RELEASE_COMMIT, "provenance.json")

    assert "declared_commits" not in evidence.metadata


def _run(
    tmp_path: Path, sample: Path, *options: str, document: dict[str, Any] | None = None
) -> tuple[Any, dict[str, Any]]:
    """`run` on the sample release plus one real scan of another commit."""
    artifacts = tmp_path / "artifacts"
    shutil.copytree(sample / "artifacts", artifacts)
    old = json.dumps(document or _sarif())
    (artifacts / "old.sarif").write_text(old, encoding="utf-8")
    out = tmp_path / "out"
    result = CliRunner(env={"COLUMNS": "300"}).invoke(
        app,
        [
            *options,
            "run",
            "--application",
            "payments-api",
            "--repository",
            "acme/payments-api",
            "--release-id",
            "2026.04.10",
            "--commit-sha",
            _RELEASE_COMMIT,
            "--artifacts-dir",
            str(artifacts),
            "--attestations-dir",
            str(sample / "attestations"),
            "--artifact-root",
            str(tmp_path),
            "--output-dir",
            str(out),
        ],
    )
    return result, json.loads((out / "bundle.json").read_text(encoding="utf-8"))


def test_run_warns_and_keeps_the_verdict(tmp_path: Path, sample_release_root: Path) -> None:
    result, bundle = _run(tmp_path, sample_release_root)

    assert result.exit_code == 0, result.output
    assert bundle["summary"]["release_status"] == "ready"
    assert "collection_errors" not in bundle or bundle["collection_errors"] == []
    assert "another commit" in result.output
    assert f"artifacts/old.sarif: {_SARIF_COMMIT}" in result.output
    report = (tmp_path / "out" / "report.md").read_text(encoding="utf-8")
    assert f"made for commit {_SARIF_COMMIT}" in report


def test_run_emits_an_ndjson_event_per_file(tmp_path: Path, sample_release_root: Path) -> None:
    result, _ = _run(tmp_path, sample_release_root, "--json-logs")

    events = [json.loads(line) for line in result.output.splitlines() if line.startswith("{")]
    assert [e for e in events if e["event"] == "evidence_commit_mismatch"] == [
        {
            "event": "evidence_commit_mismatch",
            "path": "artifacts/old.sarif",
            "declared_commits": [_SARIF_COMMIT],
            "release_commit": _RELEASE_COMMIT,
        }
    ]


@pytest.mark.parametrize("options", [(), ("--json-logs",)])
def test_a_merged_file_is_named_once_with_every_commit(
    options: tuple[str, ...], tmp_path: Path, sample_release_root: Path
) -> None:
    other = "0123456789abcdef0123456789abcdef01234567"
    document = _sarif()
    for tool, commit in (("Semgrep OSS", other), ("CodeQL", _SARIF_COMMIT)):
        run = copy.deepcopy(document["runs"][0])
        run["tool"]["driver"]["name"] = tool
        run["versionControlProvenance"][0]["revisionId"] = commit
        document["runs"].append(run)

    result, _ = _run(tmp_path, sample_release_root, *options, document=document)

    named = [line for line in result.output.splitlines() if "old.sarif" in line]
    assert len(named) == 1, result.output
    assert named[0].count(_SARIF_COMMIT) == 1
    assert named[0].count(other) == 1
