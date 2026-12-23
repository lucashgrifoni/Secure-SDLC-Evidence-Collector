"""`--artifact-root` must actually strip local paths from the bundle.

Its help text says it exists "so the bundle records repo-relative paths
instead of leaking local filesystem locations". Two ways it did not:

- `Path.relative_to` compares the strings as given, so any mismatch in how
  the two sides were expressed — `--artifact-root .` against absolute artifact
  paths, an absolute root against a relative `--artifacts-dir` — raised
  `ValueError`, which was caught and fell back to the full path. The flag
  silently did nothing while the operator believed the paths were stripped.
- `collection_errors` was never rewritten at all, neither its `path` nor the
  `reason` that embeds the path in the parser's own message.

A privacy control that fails open and stays quiet is worse than no control.
"""

from __future__ import annotations

import json
import os
import subprocess
from collections.abc import Iterator
from pathlib import Path

import pytest

from evidence_collector.application.artifact_check import check_artifacts
from evidence_collector.collectors.local import LocalArtifactCollector
from evidence_collector.domain.models import ReleaseContext
from evidence_collector.paths import posix_path_in, redact_path_in, relative_to_root

_SARIF = (
    '{"version": "2.1.0", "runs": [{"tool": {"driver": '
    '{"name": "semgrep", "rules": []}}, "results": []}]}'
)


@pytest.fixture
def workspace(tmp_path: Path) -> Iterator[Path]:
    """A repo-shaped directory, with the CWD set to it as CI would have it."""
    root = tmp_path.resolve()
    artifacts = root / "artifacts"
    artifacts.mkdir()
    (artifacts / "semgrep.sarif").write_text(_SARIF, encoding="utf-8")
    (artifacts / "broken.json").write_text('{"truncated', encoding="utf-8")
    previous = Path.cwd()
    os.chdir(root)
    try:
        yield root
    finally:
        os.chdir(previous)


def _release() -> ReleaseContext:
    return ReleaseContext(release_id="1.0.0", commit_sha="abcdef1234567890")


@pytest.mark.parametrize(
    ("dirs_are_absolute", "root_is_absolute"),
    [(True, False), (True, True), (False, False), (False, True)],
)
def test_paths_are_stripped_however_the_two_sides_are_expressed(
    workspace: Path, dirs_are_absolute: bool, root_is_absolute: bool
) -> None:
    """The flag must work for every combination a real invocation produces.

    `--artifacts-dir artifacts --artifact-root .` from a CI checkout, or
    absolute paths from a runner that expands them — all four combinations
    describe the same repository, and all four must produce the same
    repo-relative path in the bundle.
    """
    artifacts = workspace / "artifacts" if dirs_are_absolute else Path("artifacts")
    root = workspace if root_is_absolute else Path(".")

    report = LocalArtifactCollector(
        _release(), artifacts_dirs=[artifacts], artifact_root=root
    ).collect()

    raw = report.evidence[0].raw
    assert raw is not None and raw.artifact_path is not None
    recorded = Path(raw.artifact_path)
    assert not recorded.is_absolute()
    assert recorded == Path("artifacts") / "semgrep.sarif"
    assert str(workspace) not in str(recorded)


def test_collection_errors_are_stripped_too(workspace: Path) -> None:
    """The leak nobody checks: the failure path, in the published bundle."""
    report = LocalArtifactCollector(
        _release(),
        artifacts_dirs=[workspace / "artifacts"],
        artifact_root=workspace,
    ).collect()

    assert len(report.errors) == 1
    error = report.errors[0]
    assert not error.path.is_absolute()
    assert error.path == Path("artifacts") / "broken.json"
    # The parser embeds the path in its message, so the message leaks too.
    assert str(workspace) not in error.reason
    assert "broken.json" in error.reason


def test_without_the_flag_paths_are_left_exactly_as_they_were(workspace: Path) -> None:
    """Opt-in stays opt-in: no root means no rewriting, absolute or otherwise."""
    absolute_dir = workspace / "artifacts"
    report = LocalArtifactCollector(_release(), artifacts_dirs=[absolute_dir]).collect()

    raw = report.evidence[0].raw
    assert raw is not None and raw.artifact_path is not None
    assert Path(raw.artifact_path).is_absolute()


def test_a_path_outside_the_root_is_returned_unchanged(tmp_path: Path) -> None:
    """Never emit a `../../..` chain: it leaks the same thing and is wrong.

    An artifact genuinely outside the root — a scanner writing to a shared
    cache, an absolute path from another checkout — cannot be expressed
    relative to it in any useful way.
    """
    root = (tmp_path / "repo").resolve()
    root.mkdir()
    outside = (tmp_path / "elsewhere" / "scan.sarif").resolve()

    assert relative_to_root(outside, root) == outside


def test_relative_to_root_is_a_no_op_without_a_root(tmp_path: Path) -> None:
    assert relative_to_root(tmp_path / "x.json", None) == tmp_path / "x.json"


def _link_directory(link: Path, target: Path) -> bool:
    """Create a directory link, or report that this machine will not allow it."""
    try:
        link.symlink_to(target, target_is_directory=True)
        return True
    except (OSError, NotImplementedError):
        pass
    # Windows without Developer Mode refuses symlinks but allows junctions,
    # which is the shape a CI checkout actually uses there.
    result = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link), str(target)],
        capture_output=True,
        check=False,
    )
    return result.returncode == 0 and link.exists()


def test_a_symlinked_artifacts_directory_is_still_stripped(tmp_path: Path) -> None:
    """Resolving both sides made the flag fail OPEN through a link.

    An `artifacts/` directory that is a symlink or junction into a shared cache
    is a standard CI layout. `resolve()` follows the link out from under the
    root, `relative_to` raises, and the "outside the root" branch hands back
    the full absolute path — publishing exactly what the flag exists to hide.
    The lexical comparison the fix replaced got this case right, so trying it
    first is not a nicety.
    """
    repo = (tmp_path / "repo").resolve()
    cache = (tmp_path / "shared-cache").resolve()
    repo.mkdir()
    cache.mkdir()
    (cache / "semgrep.sarif").write_text(_SARIF, encoding="utf-8")

    if not _link_directory(repo / "artifacts", cache):
        pytest.skip("this machine does not allow creating directory links")

    report = LocalArtifactCollector(
        _release(), artifacts_dirs=[repo / "artifacts"], artifact_root=repo
    ).collect()

    raw = report.evidence[0].raw
    assert raw is not None and raw.artifact_path is not None
    assert not Path(raw.artifact_path).is_absolute()
    assert str(cache) not in raw.artifact_path
    assert str(tmp_path) not in raw.artifact_path


def test_artifacts_collected_through_a_link_can_be_compared_through_it(tmp_path: Path) -> None:
    """`evaluate --verify-artifacts` must not call an unchanged artifact of that layout wrong."""
    repo, cache = tmp_path / "repo", tmp_path / "shared-cache"
    repo.mkdir()
    cache.mkdir()
    (cache / "semgrep.sarif").write_text(_SARIF, encoding="utf-8")
    if not _link_directory(repo / "artifacts", cache):
        pytest.skip("this machine does not allow creating directory links")
    evidence = (
        LocalArtifactCollector(_release(), artifacts_dirs=[repo / "artifacts"], artifact_root=repo)
        .collect()
        .evidence
    )

    unchanged, _ = check_artifacts(evidence, repo)
    (cache / "semgrep.sarif").write_text("{}", encoding="utf-8")
    changed, _ = check_artifacts(evidence, repo)

    assert unchanged == []
    assert [error.path for error in changed] == ["artifacts/semgrep.sarif"]


def test_a_link_does_not_publish_the_directory_name_it_hides(tmp_path: Path) -> None:
    """Resolving leaked the target's name even when it was inside the root.

    A neutral `artifacts` link over `.internal-clientA-staging` is a deliberate
    choice; recording the target's real directory name publishes precisely the
    thing the link was covering.
    """
    repo = (tmp_path / "repo").resolve()
    hidden = repo / ".internal-clientA-staging"
    hidden.mkdir(parents=True)
    (hidden / "semgrep.sarif").write_text(_SARIF, encoding="utf-8")

    if not _link_directory(repo / "artifacts", hidden):
        pytest.skip("this machine does not allow creating directory links")

    report = LocalArtifactCollector(
        _release(), artifacts_dirs=[repo / "artifacts"], artifact_root=repo
    ).collect()

    raw = report.evidence[0].raw
    assert raw is not None and raw.artifact_path is not None
    assert "internal-clientA-staging" not in raw.artifact_path
    assert raw.artifact_path == "artifacts/semgrep.sarif"


def test_the_reason_is_redacted_even_when_the_error_escapes_its_backslashes(
    workspace: Path,
) -> None:
    """`str(OSError)` renders the filename through `repr()`, doubling backslashes.

    So a plain `str.replace(str(path), ...)` never matched on Windows, and the
    `reason` shipped the absolute path — including the username — while the
    `path` field beside it was correctly stripped.
    """
    absolute = workspace / "artifacts" / "broken.json"
    doubled = str(absolute).replace("\\", "\\\\")
    message = f"[Errno 13] Permission denied: {doubled!s} while reading {absolute}"

    redacted = redact_path_in(message, absolute, Path("artifacts") / "broken.json")

    assert str(workspace) not in redacted
    assert doubled not in redacted
    assert "broken.json" in redacted


@pytest.mark.parametrize("name", ["two\nlines.json", "relat\udcf3rio.json"])
def test_the_reason_is_redacted_when_the_error_escapes_the_file_name(name: str) -> None:
    """`repr()` also escapes a line break and a byte that is not UTF-8."""
    absolute = Path("/home/alice/clients/acme/artifacts") / name
    message = str(PermissionError(13, "Permission denied", str(absolute)))
    assert name not in message

    redacted = redact_path_in(message, absolute, Path("artifacts") / name)

    assert "alice" not in redacted
    assert posix_path_in(redacted, Path("artifacts") / name) == (
        f"[Errno 13] Permission denied: 'artifacts/{name}'"
    )


def test_redaction_is_a_no_op_when_nothing_was_rewritten(tmp_path: Path) -> None:
    path = tmp_path / "a.json"
    message = f"Invalid JSON in {path}"
    assert redact_path_in(message, path, path) == message


_TRIVY = """{
  "SchemaVersion": 2,
  "ArtifactName": "%(root)s/services/api",
  "ArtifactType": "filesystem",
  "Results": [
    {
      "Target": "%(root)s/services/api/requirements.txt",
      "Class": "lang-pkgs",
      "Type": "pip",
      "Vulnerabilities": [
        {"VulnerabilityID": "CVE-2024-1", "PkgName": "flask",
         "InstalledVersion": "2.0.0", "Severity": "HIGH"}
      ]
    }
  ]
}"""


def test_scanner_reported_paths_in_metadata_are_stripped_too(tmp_path: Path) -> None:
    """Trivy's own ArtifactName and Target carried the full local path.

    `raw.artifact_path` was correctly rewritten while
    `metadata.artifact_name` and `metadata.targets` beside it still read
    `/home/alice/clients/acme/...`. The flag promises the *bundle* records
    repo-relative paths, and metadata is in the bundle.
    """
    repo = (tmp_path / "repo").resolve()
    artifacts = repo / "artifacts"
    artifacts.mkdir(parents=True)
    (artifacts / "trivy.json").write_text(_TRIVY % {"root": repo.as_posix()}, encoding="utf-8")

    report = LocalArtifactCollector(
        _release(), artifacts_dirs=[artifacts], artifact_root=repo
    ).collect()

    assert report.evidence, "the Trivy report should have produced evidence"
    for evidence in report.evidence:
        blob = json.dumps(evidence.model_dump(mode="json"))
        assert str(repo) not in blob
        assert repo.as_posix() not in blob


@pytest.mark.parametrize("written", ["\udcf3", "\ufffd"], ids=["the byte", "a replacement"])
def test_scanner_reported_paths_are_stripped_when_the_root_is_not_utf_8(
    tmp_path: Path, written: str
) -> None:
    """Scanners write such a byte in one of two ways, and neither is the root's own."""
    (tmp_path / "trivy.json").write_text(
        json.dumps(json.loads(_TRIVY % {"root": f"{tmp_path.as_posix()}/caf{written}"})),
        encoding="utf-8",
    )

    report = LocalArtifactCollector(
        _release(), artifacts_dirs=[tmp_path], artifact_root=tmp_path / "caf\udcf3"
    ).collect()

    assert Path(report.evidence[0].metadata["artifact_name"]) == Path("services/api")


def test_a_scanner_target_that_is_not_a_local_path_is_left_alone(tmp_path: Path) -> None:
    """An image reference is not a path; rewriting it would corrupt the record."""
    repo = (tmp_path / "repo").resolve()
    artifacts = repo / "artifacts"
    artifacts.mkdir(parents=True)
    # Longest pattern first: the shorter one is a prefix of it.
    image = _TRIVY.replace(
        "%(root)s/services/api/requirements.txt", "acme/api:1.0 (debian 12)"
    ).replace("%(root)s/services/api", "acme/api:1.0")
    (artifacts / "trivy.json").write_text(image, encoding="utf-8")

    report = LocalArtifactCollector(
        _release(), artifacts_dirs=[artifacts], artifact_root=repo
    ).collect()

    metadata = report.evidence[0].metadata
    assert metadata["artifact_name"] == "acme/api:1.0"
    assert metadata["targets"] == ["acme/api:1.0 (debian 12)"]


def test_scanner_values_do_not_depend_on_the_working_directory(tmp_path: Path) -> None:
    r"""`_strip_root` resolved relative values against the process cwd.

    Whenever that directory was inside the artifact root — running from
    `<repo>/services/api` with `--artifact-root <repo>` — a container-image
    reference matched and was rewritten: `acme/api:1.0` became
    `services\api\acme\api:1.0`, and a Trivy target of `Java` became
    `services\api\Java`. That inserts the collector's own directory layout
    into fields that never held a path, and makes bundle content depend on
    where the command was run from.
    """
    repo = (tmp_path / "repo").resolve()
    artifacts = repo / "artifacts"
    nested = repo / "services" / "api"
    artifacts.mkdir(parents=True)
    nested.mkdir(parents=True)
    (artifacts / "trivy.json").write_text(
        _TRIVY.replace(
            "%(root)s/services/api/requirements.txt", "acme/api:1.0 (debian 12)"
        ).replace("%(root)s/services/api", "acme/api:1.0"),
        encoding="utf-8",
    )

    def _collect() -> dict[str, object]:
        report = LocalArtifactCollector(
            _release(), artifacts_dirs=[artifacts], artifact_root=repo
        ).collect()
        return dict(report.evidence[0].metadata)

    previous = Path.cwd()
    try:
        os.chdir(repo)
        from_root = _collect()
        os.chdir(nested)
        from_subdirectory = _collect()
    finally:
        os.chdir(previous)

    assert from_root["artifact_name"] == "acme/api:1.0"
    assert from_subdirectory == from_root, (
        "the bundle changed because of the process working directory"
    )


@pytest.mark.parametrize(
    ("label", "value", "expected"),
    [
        ("the root itself", "{root}", "."),
        ("the root with Trivy's OS decoration", "{root} (alpine 3.18.4)", ". (alpine 3.18.4)"),
        ("the root as a CycloneDX subject", "{root}@1.0", ".@1.0"),
        ("a purl that is not a path", "pkg:pypi/app@1.0", "pkg:pypi/app@1.0"),
        ("a subdirectory with the decoration", "{root}/sub (debian 12.15)", "sub (debian 12.15)"),
        ("a plain file under the root", "{root}/services/api/req.txt", "services/api/req.txt"),
        ("an image reference", "acme/api:1.0 (debian 12)", "acme/api:1.0 (debian 12)"),
        ("a bare image reference", "acme/api:1.0", "acme/api:1.0"),
        ("a language name", "Java", "Java"),
        ("an absolute path outside the root", "{outside} (alpine 3)", "{outside} (alpine 3)"),
        (
            "a sibling that starts with the root's name",
            "{root}-old/image (debian 12)",
            "{root}-old/image (debian 12)",
        ),
        ("a dotted sibling of the root", "{root}.bak/app", "{root}.bak/app"),
    ],
    ids=[
        "root",
        "root-decorated",
        "root-as-subject",
        "purl",
        "subdir-decorated",
        "plain-file",
        "image-decorated",
        "image-bare",
        "language",
        "outside-root",
        "sibling-prefix",
        "sibling-dotted",
    ],
)
def test_scanner_locations_are_stripped_even_when_decorated(
    tmp_path: Path, label: str, value: str, expected: str
) -> None:
    """Trivy composes the OS-package target as `<ArtifactName> (<family> <version>)`.

    Requiring the *whole* string to be a path meant one trailing decoration
    made the strip fail and the value shipped verbatim — so a bundle carried
    `metadata.artifact_name: "."` beside a `metadata.targets[0]` holding the
    full local path, username and hidden directory names included, both derived
    from the same source string. It fails open, silently, next to a value that
    was stripped correctly.

    The shipped fixture only ever used a strict subdirectory as the
    ArtifactName, so the root-equals-target shape was never exercised.
    """
    from evidence_collector.normalizers.engine import _strip_root

    root = (tmp_path / "repo").resolve()
    outside = (tmp_path / "elsewhere").resolve()
    rendered = value.format(root=root, outside=outside).replace("/", os.sep)
    wanted = expected.format(root=root, outside=outside).replace("/", os.sep)

    assert _strip_root(rendered, str(root)) == wanted, label


def test_the_sbom_subject_is_stripped_like_every_other_location(tmp_path: Path) -> None:
    """An SBOM generated by scanning a directory names that directory as its subject.

    `metadata.component.name` is then the absolute path, and it reached
    `bundle.json`, `report.md` and `summary.html` untouched while
    `raw.artifact_path` beside it was stripped correctly — the same flag, the
    same run, one field honouring it and one not. The composition
    `<name>@<version>` is what hid it: the whole string is not a path, so the
    strip declined it.
    """
    repo = (tmp_path / "repo").resolve()
    artifacts = repo / "artifacts"
    artifacts.mkdir(parents=True)
    (artifacts / "sbom.cdx.json").write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "metadata": {
                    "component": {"type": "application", "name": str(repo), "version": "1.0"}
                },
                "components": [{"type": "library", "name": "flask", "version": "3.0.0"}],
            }
        ),
        encoding="utf-8",
    )

    report = LocalArtifactCollector(
        _release(), artifacts_dirs=[artifacts], artifact_root=repo
    ).collect()

    sbom = next(e for e in report.evidence if e.evidence_type.value == "sbom")
    assert sbom.subject_ref is not None
    assert str(repo) not in sbom.subject_ref
    assert sbom.subject_ref == ".@1.0"
