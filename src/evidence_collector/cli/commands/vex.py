"""``sdlc-evidence vex`` — emit an OpenVEX document from a bundle.json.

Reads an existing bundle and writes a single OpenVEX 0.2.0 JSON
document that restates the bundle's exploitability story per CVE.
Designed to live next to the bundle in a release artifact set so
downstream consumers (e.g. EU CRA evidence packs) can ingest VEX
without reverse-engineering the bundle.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Annotated
from unicodedata import category

import typer

from evidence_collector.cli._bundle_io import load_bundle_or_exit
from evidence_collector.cli._errors import error_console, report_error
from evidence_collector.cli._exit_codes import EXIT_INPUT_ERROR
from evidence_collector.cli._logging import emit_event
from evidence_collector.cli._state import console, is_json_logs
from evidence_collector.cli._text import escape
from evidence_collector.exporters._atomic import write_atomic
from evidence_collector.exporters.vex import (
    OPENVEX_AUTHOR,
    MergeConflictPolicy,
    VexMergeConflictError,
    build_openvex,
    merge_consumed_vex,
)
from evidence_collector.parsers.vex import VexStatement, parse_vex

_NO_AUTHOR = (
    "The author of this document is the collector, and OpenVEX requires an individual "
    "or an organization. Name yours with --author."
)
# The limit of an application or an approver in the domain model.
_AUTHOR_LIMIT = 200
# Control, format, private use and surrogate characters, line and paragraph separators.
_NOT_TEXT = frozenset({"Cc", "Cf", "Co", "Cs", "Zl", "Zp"})
# The two format characters that Persian words and joined emoji need.
_JOINERS = "\u200c\u200d"


def _first(limit: int, items: Sequence[str]) -> str:
    more = f" and {len(items) - limit} more" if len(items) > limit else ""
    return ", ".join(items[:limit]) + more


def _products(statement: VexStatement) -> str:
    return _first(3, statement.products) or "no product"


def _checked_author(value: str) -> str:
    """The author in ``value``, or a usage error.

    Only the white space around it is dropped. A name that was cut or cleaned is
    another name, and this one says who answers for the document.
    """
    author = value.strip()
    if len(author) > _AUTHOR_LIMIT:
        raise typer.BadParameter(
            f"--author must have at most {_AUTHOR_LIMIT} characters; got {len(author)}."
        )
    for char in author:
        if category(char) in _NOT_TEXT and char not in _JOINERS:
            raise typer.BadParameter(
                f"--author must be plain text on one line; it has U+{ord(char):04X}."
            )
    if not any(map(str.isalnum, author)):
        raise typer.BadParameter(
            f"--author must name an individual or an organization; got '{author}'."
        )
    return author


def register(app: typer.Typer) -> None:
    """Attach the ``vex`` command to ``app``."""

    @app.command("vex")
    def cmd_vex(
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
                help="Path to the bundle.json to translate into OpenVEX.",
            ),
        ],
        output: Annotated[
            Path,
            typer.Option(
                "--output",
                "-o",
                help="Where to write the OpenVEX JSON document.",
            ),
        ] = Path("openvex.json"),
        author: Annotated[
            str,
            typer.Option(
                "--author",
                help=(
                    "Who answers for this document: a name, an email address or a URI. "
                    "OpenVEX requires an individual or an organization, and the default, "
                    "the collector, is neither."
                ),
            ),
        ] = OPENVEX_AUTHOR,
        consume: Annotated[
            list[Path] | None,
            typer.Option(
                "--consume",
                help=(
                    "Path to an external VEX document (OpenVEX / CycloneDX VEX / CSAF) "
                    "to merge into the bundle-derived statements. Repeatable."
                ),
            ),
        ] = None,
        product: Annotated[
            list[str] | None,
            typer.Option(
                "--product",
                help=(
                    "An identifier of this release (purl, CPE, CycloneDX ref or CSAF "
                    "product id) that --consume statements may name. Repeatable. The "
                    "bundle's own pkg:generic id always counts; statements naming no "
                    "release product are skipped with a warning."
                ),
            ),
        ] = None,
        policy: Annotated[
            str,
            typer.Option(
                "--policy",
                help=(
                    "Conflict policy when --consume sources disagree with the bundle: "
                    "first-wins | last-wins | fail. Default: last-wins."
                ),
            ),
        ] = "last-wins",
    ) -> None:
        """Emit an OpenVEX 0.2.0 document derived from BUNDLE_PATH."""
        if policy not in {p.value for p in MergeConflictPolicy}:
            raise typer.BadParameter(
                f"--policy must be one of first-wins, last-wins, fail; got '{policy}'."
            )
        author = _checked_author(author)
        bundle = load_bundle_or_exit(bundle_path, event="vex_failed")

        document = build_openvex(bundle, author=author)

        consumed_count = 0
        skipped: list[VexStatement] = []
        applied: list[VexStatement] = []
        rejected: list[str] = []
        if consume:
            consumed_statements = []
            for path in consume:
                unusable: list[str] = []
                consumed_statements.extend(parse_vex(path, unusable))
                rejected.extend(f"{path.name}: {reason}" for reason in unusable)
            try:
                document = merge_consumed_vex(
                    document,
                    bundle,
                    consumed_statements,
                    policy=MergeConflictPolicy(policy),
                    products=product or (),
                    skipped=skipped,
                    applied=applied,
                )
            except VexMergeConflictError as exc:
                report_error(
                    "VEX merge conflict",
                    exc,
                    event="vex_failed",
                    bundle=str(bundle_path),
                    policy=policy,
                )
                raise typer.Exit(code=EXIT_INPUT_ERROR) from exc
            consumed_count = len(consumed_statements) - len(skipped)
            if skipped and not is_json_logs():
                listed = _first(5, [f"{s.cve_id} ({_products(s)})" for s in skipped])
                # The identifiers come from the consumed file: escaped, so
                # `[/x]` in one cannot raise MarkupError and abort the write.
                console.print(
                    f"[status.warn]Skipped {len(skipped)} consumed statement(s) that name no "
                    f"product of this release:[/status.warn] {escape(listed)}. Pass "
                    "--product with the release's purl to apply them."
                )
            if rejected and not is_json_logs():
                console.print(
                    "[status.warn]Not used from the consumed VEX:[/status.warn] "
                    + escape(_first(5, rejected)),
                    soft_wrap=True,
                )

        text = json.dumps(document, indent=2, sort_keys=False)
        write_atomic(output, text, inputs=[bundle_path])

        statements = document.get("statements", [])
        no_author = author == OPENVEX_AUTHOR
        if is_json_logs():
            emit_event(
                "vex_emitted",
                bundle=str(bundle_path),
                output=str(output),
                statements=len(statements),
                consumed=consumed_count,
                applied=len(applied),
                skipped=len(skipped),
                rejected=len(rejected),
                policy=policy,
                **({"warnings": [_NO_AUTHOR]} if no_author else {}),
            )
        else:
            merged = (
                str(consumed_count)
                if len(applied) == consumed_count
                else f"{len(applied)} of {consumed_count}"
            )
            console.print(
                f"[output]OpenVEX[/output] · {len(statements)} statement(s)"
                + (f" (merged {merged} consumed, policy={policy})" if consumed_count else "")
                + f" → {escape(str(output))}"
            )
            if no_author:
                error_console.print(f"[status.warn]{_NO_AUTHOR}[/status.warn]", soft_wrap=True)
