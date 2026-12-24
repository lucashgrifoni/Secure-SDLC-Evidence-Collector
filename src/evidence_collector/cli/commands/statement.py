"""``sdlc-evidence statement`` — wrap a bundle as an in-toto Statement v1.

Produces an in-toto Statement file that can be signed with cosign
keyless and consumed by GUAC, Kyverno, OPA Gatekeeper, and any other
Sigstore-aware verifier. Optionally emits an unsigned DSSE envelope
for callers that want to hand the file straight to a signing pipeline.

This command never signs anything — keeping private keys out of the
collector is the right boundary for an evidence-collection tool.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated, Any, cast

import typer

from evidence_collector.cli._bundle_io import load_bundle_or_exit
from evidence_collector.cli._errors import error_console, report_error
from evidence_collector.cli._exit_codes import EXIT_INPUT_ERROR
from evidence_collector.cli._logging import emit_event
from evidence_collector.cli._state import console, is_json_logs
from evidence_collector.cli._text import escape
from evidence_collector.controls.waivers import waived_control_ids
from evidence_collector.domain.enums import ReleaseStatus
from evidence_collector.domain.models import EvidenceBundle
from evidence_collector.exporters._atomic import write_all_or_nothing
from evidence_collector.exporters.intoto import (
    PREDICATE_TYPE_NAMES,
    PredicateType,
    VsaInputError,
    build_dsse_envelope,
    build_statement,
    predicate_type_url,
)

# ADR-0007, amendment of 2026-12-24: the bundle is not what either type says it is.
_TYPE_WARNINGS: dict[PredicateType, str] = {
    "witness": (
        "--predicate-type witness is deprecated: it puts a type under witness.dev on the "
        "bundle, and Witness does not define that type. Use evidence-bundle (the default) or "
        "svr instead. A later major version may remove it."
    ),
    "slsa-provenance": (
        "--predicate-type slsa-provenance is deprecated: it puts the SLSA provenance type on "
        "the bundle, which has no buildDefinition or runDetails. Use evidence-bundle (the "
        "default) or svr instead. A later major version may remove it."
    ),
}


def register(app: typer.Typer) -> None:
    """Attach the ``statement`` command to ``app``."""

    @app.command("statement")
    def cmd_statement(
        bundle_path: Annotated[
            Path,
            typer.Argument(
                # No exists=True: Click validates it BEFORE the command body and
                # raises UsageError -> exit 2, the not_ready code. The body below
                # already catches OSError and exits EXIT_INPUT_ERROR, which is what
                # the README promises for every input failure.
                metavar="BUNDLE_PATH",
                file_okay=True,
                dir_okay=False,
                readable=True,
                help="Path to the bundle.json to wrap.",
            ),
        ],
        output: Annotated[
            Path,
            typer.Option(
                "--output",
                "-o",
                help="Where to write the in-toto Statement JSON.",
            ),
        ] = Path("statement.intoto.json"),
        dsse_envelope: Annotated[
            bool,
            typer.Option(
                "--dsse-envelope/--no-dsse-envelope",
                help=(
                    "Also write an unsigned DSSE envelope (.dsse.json) "
                    "next to the Statement. The envelope is ready for "
                    "external signing (cosign sign-blob, custom KMS)."
                ),
            ),
        ] = False,
        predicate_type: Annotated[
            str,
            typer.Option(
                "--predicate-type",
                help=(
                    "predicateType variant: 'evidence-bundle' (default, "
                    "project-native), 'svr' (in-toto Simple Verification "
                    "Result v0.2 — emits a verdict summary instead of the "
                    "bundle) or 'vsa' (SLSA Verification Summary v1: the "
                    "verdict about the artifact of the release. It needs "
                    "--resource-uri and a bundle made with `run "
                    "--artifact-digest`, and nothing checks that digest "
                    "against the artifact). Deprecated: 'slsa-provenance' (the "
                    "SLSA Provenance v1 URI on the bundle, without buildDefinition "
                    "or runDetails) and 'witness' (a witness.dev URI on the "
                    "bundle; `witness verify` was never tested against it)."
                ),
            ),
        ] = "evidence-bundle",
        resource_uri: Annotated[
            str | None,
            typer.Option(
                "--resource-uri",
                metavar="URI",
                help=(
                    "Only for --predicate-type vsa, which needs it: the URI that "
                    "consumers fetch the artifact from. They compare it as text. "
                    "It is written as given, and a presigned URL carries a credential."
                ),
            ),
        ] = None,
    ) -> None:
        """Wrap BUNDLE_PATH as an in-toto Statement v1 JSON document."""
        if predicate_type not in PREDICATE_TYPE_NAMES:
            message = (
                f"Unknown --predicate-type '{predicate_type}'. Valid values: "
                f"{', '.join(PREDICATE_TYPE_NAMES)}."
            )
            report_error(message, event="statement_failed", bundle=str(bundle_path))
            raise typer.Exit(code=EXIT_INPUT_ERROR)
        if resource_uri is not None and predicate_type != "vsa":
            message = "--resource-uri is only for --predicate-type vsa."
            report_error(message, event="statement_failed", bundle=str(bundle_path))
            raise typer.Exit(code=EXIT_INPUT_ERROR)
        bundle = load_bundle_or_exit(bundle_path, event="statement_failed")

        # Safe cast: predicate_type was validated against the literal
        # set above; mypy needs the explicit narrowing.
        predicate_type_literal = cast(PredicateType, predicate_type)
        try:
            statement = build_statement(
                bundle, predicate_type=predicate_type_literal, resource_uri=resource_uri
            )
        except VsaInputError as exc:
            report_error(
                "Cannot write a VSA", exc, event="statement_failed", bundle=str(bundle_path)
            )
            raise typer.Exit(code=EXIT_INPUT_ERROR) from exc
        payloads = {output: json.dumps(statement, indent=2, sort_keys=False)}

        envelope_path: Path | None = None
        if dsse_envelope:
            envelope = build_dsse_envelope(statement)
            envelope_path = output.with_suffix(".dsse.json")
            payloads[envelope_path] = json.dumps(envelope, indent=2, sort_keys=False)
        # One all-or-nothing write: the statement and its envelope describe the
        # same bundle, or neither file changes. Two independent writes left a
        # new statement beside the previous bundle's envelope when the second
        # one failed (on Windows, another process holding the envelope open).
        write_all_or_nothing(payloads, inputs=[bundle_path])

        emitted_predicate_url = predicate_type_url(predicate_type_literal)
        warnings: list[str] = []
        if predicate_type_literal in _TYPE_WARNINGS:
            warnings.append(_TYPE_WARNINGS[predicate_type_literal])
        fields: dict[str, Any] = {}
        if predicate_type == "vsa":
            fields["verification_result"] = statement["predicate"]["verificationResult"]
            warnings += _vsa_warnings(bundle)
        if warnings:
            fields["warnings"] = warnings
        if is_json_logs():
            emit_event(
                "statement_emitted",
                bundle=str(bundle_path),
                statement=str(output),
                envelope=str(envelope_path) if envelope_path else None,
                predicate_type=emitted_predicate_url,
                predicate_type_name=predicate_type,
                **fields,
            )
        else:
            console.print(
                f"[output]in-toto Statement[/output] · "
                f"predicateType={emitted_predicate_url} → {escape(str(output))}"
            )
            if envelope_path is not None:
                console.print(
                    f"[output]DSSE envelope (unsigned)[/output] → {escape(str(envelope_path))}"
                )
            if predicate_type == "vsa":
                console.print(
                    f"[output]verificationResult[/output] {fields['verification_result']}"
                )
            for warning in warnings:
                error_console.print(f"[status.warn]{escape(warning)}[/status.warn]", soft_wrap=True)


def _vsa_warnings(bundle: EvidenceBundle) -> list[str]:
    """What the reader of a VSA cannot see in ``verificationResult``."""
    warnings = []
    if bundle.summary.release_status is ReleaseStatus.CONDITIONAL:
        warnings.append(
            "The release is conditional. A VSA can only say PASSED or FAILED, and only a "
            "ready release is PASSED, so this one says FAILED."
        )
    if waived := waived_control_ids(bundle):
        warnings.append(
            f"{len(waived)} of {len(bundle.control_evaluations)} controls were waived, not "
            f"verified: {', '.join(waived)}. The document names them only in the annotation "
            "of its subject."
        )
    return warnings
