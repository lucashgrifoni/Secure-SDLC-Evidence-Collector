"""``statement --predicate-type vsa``: the verdict of a release, about its artifact."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from evidence_collector.exporters.intoto import PREDICATE_TYPE_NAMES
from tests.conftest import Cli

pytestmark = pytest.mark.integration

_SAMPLE = Path("examples/sample_release")
_CATALOG = Path("src/evidence_collector/controls/data/catalog.yaml")
_IDENTITY = [
    *("--application", "payments-api", "--repository", "acme/payments-api"),
    *("--release-id", "2026.04.10", "--commit-sha", "abcdef1234567890"),
]
_ARTIFACT = "7063b8a9" * 8
_URI = "pkg:pypi/payments-api@2026.4.10"
_CONDITIONAL = "The release is conditional"
_ATTESTATIONS = ("--attestations-dir", _SAMPLE / "attestations")
#: What the sample release is given besides its artifacts, by the verdict it gets.
_VERDICTS: dict[str, tuple[str | Path, ...]] = {
    "ready": _ATTESTATIONS,
    "conditional": (*_ATTESTATIONS, "--catalog", "catalog-osps-baseline.yaml"),
    "not_ready": (),
}
#: A control that the conditional release lacks the evidence for.
_MISSING = "OSPS-QA-03.01"


def _waive(folder: Path, *control_ids: str) -> Path:
    folder.mkdir()
    for control_id in control_ids:
        waiver = {
            "exception_id": f"EXC-{control_id}",
            "control_id": control_id,
            "approver": "appsec-lead@example.com",
            "approved_at": "2026-05-05T10:00:00Z",
            "expires_at": "2036-01-01T00:00:00Z",
            "justification": "Accepted by the team for this release only.",
            "scope": {"application": "payments-api", "release_id": "2026.04.10"},
        }
        (folder / f"{control_id}.json").write_text(json.dumps(waiver), encoding="utf-8")
    return folder


def _bundle(cli: Cli, tmp_path: Path, status: str = "ready", *options: str | Path) -> Path:
    """A bundle of the sample release that has the verdict ``status``."""
    output = tmp_path / "out"
    _, _, err = cli(
        *("run", *_IDENTITY, f"--artifact-digest=sha256:{_ARTIFACT}"),
        *("--artifacts-dir", _SAMPLE / "artifacts", *_VERDICTS[status], *options),
        *("--output-dir", output),
    )
    bundle = output / "bundle.json"
    assert json.loads(bundle.read_text("utf-8"))["summary"]["release_status"] == status, err
    return bundle


def _edit(bundle: Path, **changes: Any) -> None:
    """Change fields of the bundle; a nested one is written ``release__artifact_digest``."""
    document = json.loads(bundle.read_text("utf-8"))
    for name, value in changes.items():
        *parents, field = name.split("__")
        target = document
        for parent in parents:
            target = target[parent]
        target[field] = value
    bundle.write_text(json.dumps(document), encoding="utf-8")


def _statement(
    cli: Cli, bundle: Path, *options: str, uri: str | None = _URI
) -> tuple[int, str, str]:
    resource = () if uri is None else ("--resource-uri", uri)
    output = bundle.with_name("vsa.json")
    return cli(*options, "statement", bundle, "--predicate-type", "vsa", *resource, "-o", output)


def _vsa(cli: Cli, bundle: Path) -> dict[str, Any]:
    code, _, err = _statement(cli, bundle)
    assert code == 0, err
    document: dict[str, Any] = json.loads(bundle.with_name("vsa.json").read_text("utf-8"))
    return document


def test_a_ready_release_is_passed(cli: Cli, tmp_path: Path) -> None:
    """The whole document: a strict decoder refuses a key that the format does not have."""
    bundle = _bundle(cli, tmp_path)
    digest = cli("verify", bundle)[1].strip()
    recorded = json.loads(bundle.read_text("utf-8"))
    catalog = hashlib.sha256(_CATALOG.read_bytes())

    code, out, err = _statement(cli, bundle)

    assert (code, err) == (0, "")
    assert "verificationResult PASSED" in out
    name = base64.urlsafe_b64encode(catalog.digest()).decode().rstrip("=")
    control_ids = sorted(control["control_id"] for control in recorded["control_evaluations"])
    assert json.loads(bundle.with_name("vsa.json").read_text("utf-8")) == {
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": "https://slsa.dev/verification_summary/v1",
        "subject": [
            {
                "name": "acme/payments-api@2026.04.10",
                "digest": {"sha256": _ARTIFACT},
                "annotations": {"sdlcEvidenceBundle": {"sha256": digest}},
            }
        ],
        "predicate": {
            "verifier": {
                "id": "https://github.com/lucashgrifoni/secure-sdlc-evidence-collector"
                "/release-verdict"
            },
            "timeVerified": recorded["generated_at"],
            "resourceUri": _URI,
            "policy": {
                "uri": f"ni:///sha-256;{name}",
                "digest": {"sha256": catalog.hexdigest()},
            },
            "verificationResult": "PASSED",
            "verifiedLevels": [
                *(f"SDLC_EVIDENCE_{control_id}_PASSED" for control_id in control_ids),
                "SDLC_EVIDENCE_RELEASE_READY",
            ],
        },
    }


@pytest.mark.parametrize("status", ["conditional", "not_ready"])
def test_any_other_release_is_failed(cli: Cli, tmp_path: Path, status: str) -> None:
    bundle = _bundle(cli, tmp_path, status)

    code, out, err = _statement(cli, bundle)

    predicate = json.loads(bundle.with_name("vsa.json").read_text("utf-8"))["predicate"]
    assert (predicate["verificationResult"], predicate["verifiedLevels"]) == ("FAILED", ["FAILED"])
    assert code == 0
    assert "verificationResult FAILED" in out
    # Nobody expects FAILED for a release that the default gate lets through.
    assert (_CONDITIONAL in err) is (status == "conditional")
    assert bool(err) is (status == "conditional")


def test_a_passed_document_says_which_controls_were_waived(cli: Cli, tmp_path: Path) -> None:
    catalog = cli("--json-logs", "controls")[1]
    control_ids = [control["control_id"] for control in json.loads(catalog)["controls"]]
    waivers = _waive(tmp_path / "waivers", *control_ids)
    (tmp_path / "empty").mkdir()
    code, _, err = cli(
        *("run", *_IDENTITY, f"--artifact-digest=sha256:{_ARTIFACT}"),
        *("--artifacts-dir", tmp_path / "empty", "--exceptions-dir", waivers),
        *("--output-dir", tmp_path / "out"),
    )
    assert code == 0, err
    bundle = tmp_path / "out" / "bundle.json"

    code, out, err = _statement(cli, bundle)

    document = json.loads(bundle.with_name("vsa.json").read_text("utf-8"))
    assert code == 0
    assert document["predicate"]["verificationResult"] == "PASSED"
    assert document["predicate"]["verifiedLevels"] == ["SDLC_EVIDENCE_RELEASE_READY"]
    annotation = document["subject"][0]["annotations"]["sdlcEvidenceBundle"]
    assert annotation["waivedControls"] == sorted(control_ids)
    assert f"{len(control_ids)} of {len(control_ids)}" in err
    assert all(control_id in err for control_id in control_ids)
    assert "waived" not in out


def test_json_logs_have_every_warning_in_the_event(cli: Cli, tmp_path: Path) -> None:
    waivers = _waive(tmp_path / "waivers", _MISSING)
    bundle = _bundle(cli, tmp_path, "conditional", "--exceptions-dir", waivers)

    code, out, err = _statement(cli, bundle, "--json-logs")

    event = json.loads(out)
    assert (code, err) == (0, "")
    assert event["event"] == "statement_emitted"
    assert event["verification_result"] == "FAILED"
    conditional, waived = event["warnings"]
    assert _CONDITIONAL in conditional
    recorded = json.loads(bundle.read_text("utf-8"))
    assert waived.startswith(f"1 of {len(recorded['control_evaluations'])} controls")
    assert _MISSING in waived


def test_the_event_has_no_key_that_does_not_apply(cli: Cli, tmp_path: Path) -> None:
    bundle = _bundle(cli, tmp_path)

    event = json.loads(_statement(cli, bundle, "--json-logs")[1])
    assert event["verification_result"] == "PASSED"
    assert "warnings" not in event

    svr = json.loads(
        cli("--json-logs", "statement", bundle, "--predicate-type", "svr", "-o", tmp_path / "s")[1]
    )
    assert "verification_result" not in svr


def test_a_control_id_cannot_write_on_the_terminal(cli: Cli, tmp_path: Path) -> None:
    waivers = _waive(tmp_path / "waivers", _MISSING)
    bundle = _bundle(cli, tmp_path, "conditional", "--exceptions-dir", waivers)
    document = json.loads(bundle.read_text("utf-8"))
    for control in document["control_evaluations"]:
        if control["evaluation_status"] == "waived":
            control["control_id"] = "X[red]\x1b[2K"
    bundle.write_text(json.dumps(document), encoding="utf-8")

    assert "X[red]\\x1b[2K" in _statement(cli, bundle)[2]


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"release__artifact_digest": None}, "records no digest of the artifact"),
        ({"release__artifact_digest": _ARTIFACT}, "is not sha256: and 64 hex digits"),
        ({"release__artifact_digest": f"sha512:{_ARTIFACT}"}, "is not sha256: and 64 hex digits"),
        ({"release__artifact_digest": f"sha256:{_ARTIFACT}ab"}, "is not sha256: and 64 hex digits"),
        (
            {"release__artifact_digest": f"ghcr.io/acme/payments@sha256:{_ARTIFACT}"},
            "is not sha256: and 64 hex digits",
        ),
        ({"catalog": None}, "does not record its control catalog"),
    ],
)
def test_a_bundle_that_lacks_a_fact_writes_nothing(
    cli: Cli, tmp_path: Path, changes: dict[str, Any], reason: str
) -> None:
    bundle = _bundle(cli, tmp_path)
    _edit(bundle, **changes)

    code, out, err = _statement(cli, bundle)

    assert (code, out) == (3, "")
    assert "Cannot write a VSA" in err
    assert reason in err
    assert not bundle.with_name("vsa.json").exists()


@pytest.mark.parametrize(
    ("uri", "reason"),
    [
        (None, "has to be the absolute URI"),
        ("payments-api-2026.4.10.whl", "has to be the absolute URI"),
        ("C:/dist/payments.whl", "Windows drive"),
        ("c:/dist/payments.whl", "Windows drive"),
        ("C:\\dist\\payments.whl", "Windows drive"),
        ("file:///srv/dist/payments.whl", "file on one machine"),
        ("FILE:/srv/dist/payments.whl", "file on one machine"),
        ("https://user:s3cr3t@host.example/payments.whl", "user information"),
        ("git+https://s3cr3t@host.example/payments.git", "user information"),
    ],
)
@pytest.mark.parametrize("options", [(), ("--json-logs",)], ids=["text", "json"])
def test_a_resource_uri_that_cannot_be_shared_is_refused(
    cli: Cli, tmp_path: Path, uri: str | None, reason: str, options: tuple[str, ...]
) -> None:
    bundle = _bundle(cli, tmp_path)

    code, out, err = _statement(cli, bundle, *options, uri=uri)

    assert code == 3
    assert reason in out + err
    assert "s3cr3t" not in out + err
    assert not options or json.loads(out)["event"] == "statement_failed"
    assert not bundle.with_name("vsa.json").exists()


@pytest.mark.parametrize(
    "uri",
    [
        "pkg:npm/%40acme/payments@1.2.3",
        "https://host.example/@acme/payments@1.2.3.tgz?by=a@b",
        "oci://registry.example:5000/acme/payments@sha256:" + _ARTIFACT,
    ],
)
def test_an_at_sign_outside_the_authority_is_kept(cli: Cli, tmp_path: Path, uri: str) -> None:
    bundle = _bundle(cli, tmp_path)

    code, _, err = _statement(cli, bundle, uri=uri)

    assert code == 0, err
    predicate = json.loads(bundle.with_name("vsa.json").read_text("utf-8"))["predicate"]
    assert predicate["resourceUri"] == uri


@pytest.mark.parametrize("predicate_type", sorted({*PREDICATE_TYPE_NAMES} - {"vsa"}))
def test_the_resource_uri_is_refused_with_another_type(
    cli: Cli, tmp_path: Path, predicate_type: str
) -> None:
    bundle, output = _bundle(cli, tmp_path), tmp_path / "statement.json"

    code, out, err = cli(
        *("statement", bundle, "--predicate-type", predicate_type),
        *("--resource-uri", _URI, "-o", output),
    )

    assert (code, out) == (3, "")
    assert "--resource-uri is only for --predicate-type vsa" in err
    assert not output.exists()


def test_the_digest_of_the_subject_is_lower_case(cli: Cli, tmp_path: Path) -> None:
    bundle = _bundle(cli, tmp_path)
    _edit(bundle, release__artifact_digest=f"sha256:{_ARTIFACT.upper()}")

    assert _vsa(cli, bundle)["subject"][0]["digest"] == {"sha256": _ARTIFACT}


def test_the_name_of_the_policy_is_the_one_in_rfc_6920(cli: Cli, tmp_path: Path) -> None:
    """The example of section 8.1 of the RFC, for a file with the text ``Hello World!``."""
    bundle = _bundle(cli, tmp_path)
    digest = hashlib.sha256(b"Hello World!").hexdigest()
    _edit(bundle, catalog__origin="custom", catalog__name="own.yaml", catalog__sha256=digest)

    assert _vsa(cli, bundle)["predicate"]["policy"] == {
        "uri": "ni:///sha-256;f4OxZX_x_FO5LcGBSKHWXfwtSx-j1ncoSt3SABJtkGk",
        "digest": {"sha256": digest},
    }


@pytest.mark.parametrize(
    ("generated_at", "expected"),
    [
        ("2026-04-10T12:00:00+02:00", "2026-04-10T10:00:00Z"),
        ("2026-04-10T12:00:00", "2026-04-10T12:00:00Z"),
    ],
)
def test_the_time_is_in_utc(cli: Cli, tmp_path: Path, generated_at: str, expected: str) -> None:
    bundle = _bundle(cli, tmp_path)
    _edit(bundle, generated_at=generated_at)
    svr = tmp_path / "svr.json"
    cli("statement", bundle, "--predicate-type", "svr", "-o", svr)

    assert _vsa(cli, bundle)["predicate"]["timeVerified"] == expected
    # An SVR that exists keeps its bytes.
    assert json.loads(svr.read_text("utf-8"))["predicate"]["timeCreated"] == generated_at


def test_two_exports_are_the_same_file_and_so_is_the_envelope(cli: Cli, tmp_path: Path) -> None:
    bundle = _bundle(cli, tmp_path)
    first = _vsa(cli, bundle)
    written = bundle.with_name("vsa.json").read_bytes()

    code, _, err = cli(
        *("statement", bundle, "--predicate-type", "vsa", "--resource-uri", _URI),
        *("--dsse-envelope", "-o", bundle.with_name("vsa.json")),
    )

    assert code == 0, err
    assert bundle.with_name("vsa.json").read_bytes() == written
    envelope = json.loads(bundle.with_name("vsa.dsse.json").read_text("utf-8"))
    assert json.loads(base64.b64decode(envelope["payload"])) == first
