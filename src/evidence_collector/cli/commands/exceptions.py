"""``sdlc-evidence exceptions`` — inspect and validate waiver files."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer
from pydantic import ValidationError
from rich.table import Table

from evidence_collector.cli._errors import report_error
from evidence_collector.cli._exit_codes import EXIT_INPUT_ERROR
from evidence_collector.cli._logging import emit_event
from evidence_collector.cli._state import console, is_json_logs
from evidence_collector.cli._text import escape
from evidence_collector.controls import load_catalog
from evidence_collector.controls.waivers import (
    LONG_WAIVER_DAYS,
    coverage_warnings,
    unknown_control,
    waiver_days,
)
from evidence_collector.domain.models import EvidenceException
from evidence_collector.parsers import parse_exception
from evidence_collector.parsers._common import ParseError


def _in_force(exception: EvidenceException, now: datetime) -> bool:
    """Whether the engine would honour this waiver right now.

    These commands used to test only `now >= expires_at`, so a waiver approved
    for a future window was reported as "valid" and counted "active" while
    `run` and `evaluate` refused it as not yet in effect. The window has two
    ends — `examples/sample_release/exceptions/README.md` documents it as
    half-open — and a reporting command that disagrees with the gate about
    which waivers are live is worse than one that says nothing.

    Scope is deliberately not considered: these commands inspect files without
    an application or release in hand, so a scoped waiver is neither in nor out
    of scope here. Only the time window is decidable.
    """
    return exception.approved_at <= now < exception.expires_at


def _window_note(exception: EvidenceException, now: datetime) -> str:
    """Say why a well-formed waiver is not in force, if it is not."""
    if now >= exception.expires_at:
        return " [status.warn](EXPIRED — waives nothing)[/status.warn]"
    if now < exception.approved_at:
        return (
            f" [status.warn](NOT YET IN EFFECT until "
            f"{exception.approved_at.isoformat()} — waives nothing)[/status.warn]"
        )
    return ""


def _file_prefix(verb: str, path: Path, exc: BaseException) -> str:
    """Name the file once in a parse failure.

    Parser messages already name the file they rejected, so prefixing them
    with the path printed it twice. Pydantic details are reported without the
    parser's wrapper (see ``error_detail``), so only they need the path here.
    """
    if isinstance(exc.__cause__, ValidationError):
        return f"{verb} exception file {path}"
    return f"{verb} exception file"


def register(app: typer.Typer) -> None:
    """Attach the ``exceptions`` sub-app to ``app``."""

    exceptions_app = typer.Typer(
        name="exceptions",
        help="Inspect and validate Secure SDLC exception (waiver) files.",
        add_completion=False,
    )
    app.add_typer(exceptions_app)

    @exceptions_app.callback(invoke_without_command=True)
    def exceptions_callback(ctx: typer.Context) -> None:
        # Same as the bare `sdlc-evidence`: help on stdout, exit 0.
        # `no_args_is_help` printed the same help but went through the
        # usage-error path, so the group exited 3 where the root exits 0.
        if ctx.invoked_subcommand is None:
            typer.echo(ctx.get_help())
            raise typer.Exit(code=0)

    @exceptions_app.command("validate")
    def cmd_exceptions_validate(
        paths: Annotated[
            list[Path],
            typer.Argument(
                metavar="PATHS...", help="One or more exception YAML/JSON files to validate"
            ),
        ],
        catalog_path: Annotated[
            # str, not Path: Path drops a leading ./, which the bundled-catalog
            # fallback needs to tell an explicit local path from a bare name.
            str | None,
            typer.Option(
                "--catalog",
                help="Control catalog that must have the control of each waiver: a path, or "
                "the bare name of a bundled catalog (`catalog` is the default one)",
            ),
        ] = None,
    ) -> None:
        """Validate one or more exception files against the canonical schema.

        Accepts multiple paths so it can be wired as a pre-commit hook. Each
        file is reported on its own line. Exits 3 if any file is missing or
        invalid, 0 when all are valid. With `--catalog`, a waiver for a
        control that the catalog does not have is invalid too. To check a
        whole directory, use `exceptions list`.

        \f
        It used to exit 1 here, which the README reserves for the
        ``conditional`` verdict and nothing else — and a waiver file that
        does not exist is a bad input, not a softer release outcome. It also
        disagreed with its sibling ``exceptions list``. Any exit code works
        for a pre-commit hook, which only distinguishes zero from non-zero,
        so the taxonomy wins.
        """
        if not paths:
            report_error("No exception files given.", event="exception_invalid")
            raise typer.Exit(code=EXIT_INPUT_ERROR)
        controls = load_catalog(catalog_path) if catalog_path is not None else []
        catalog_ids = [control.control_id for control in controls]
        invalid = 0
        for path in paths:
            if path.is_dir():
                invalid += 1
                report_error(
                    f"{path} is a directory; use `sdlc-evidence exceptions list {path}`",
                    event="exception_invalid",
                    path=str(path),
                )
                continue
            try:
                exception = parse_exception(path)
            except (ParseError, OSError) as exc:
                invalid += 1
                report_error(
                    _file_prefix("Invalid", path, exc),
                    exc,
                    event="exception_invalid",
                    path=str(path),
                )
                continue
            unknown = unknown_control(exception.control_id, catalog_ids) if catalog_ids else None
            if unknown:
                invalid += 1
                report_error(
                    f"Invalid exception file {path}: {unknown}",
                    event="exception_invalid",
                    path=str(path),
                )
                continue
            # Expiry is not a schema error, so it must not change this
            # command's exit contract (it ships as a pre-commit hook). It is
            # still worth saying out loud: a well-formed waiver that expired
            # waives nothing, and silence here reads as approval.
            now = datetime.now(tz=UTC)
            warnings = coverage_warnings(exception)
            if is_json_logs():
                emit_event(
                    "exception_validated",
                    path=str(path),
                    exception=exception.model_dump(mode="json"),
                    in_force=_in_force(exception, now),
                    scope_evaluated=False,
                    warnings=warnings,
                )
                continue
            notes = _window_note(exception, now)
            if warnings:
                notes += f" [status.warn]({', '.join(warnings)})[/status.warn]"
            # Waiver fields are free text from the file: escaped, so `[/x]` in
            # an approver cannot raise MarkupError and `[tag]` is not dropped.
            console.print(
                f"[status.ok]{escape(exception.exception_id)}[/status.ok] valid · "
                f"control={escape(exception.control_id)} · "
                f"approver={escape(exception.approver)} "
                f"· expires_at={exception.expires_at.isoformat()}{notes}"
            )
        if invalid:
            raise typer.Exit(code=EXIT_INPUT_ERROR)

    @exceptions_app.command("list")
    def cmd_exceptions_list(
        directory: Annotated[
            Path,
            typer.Argument(
                metavar="DIRECTORY", help="Directory containing exception YAML/JSON files"
            ),
        ],
    ) -> None:
        """List every exception in a directory, flagging the dormant ones.

        "Active" means only that the waiver is inside its approval window;
        scope is applied by `run` and `evaluate`. Exits 3 when a file cannot
        be parsed or an exception id is defined twice, 0 otherwise.

        \f
        Scope is not decidable without an application and a release to check
        against, so a waiver scoped to a different application is still
        counted active. The footer says so rather than leaving the reader to
        infer a stronger claim than the command can make.
        """
        if not directory.is_dir():
            report_error(f"Not a directory: {directory}", event="exceptions_failed")
            raise typer.Exit(code=EXIT_INPUT_ERROR)
        table = Table(title=f"Exceptions in {directory}")
        table.add_column("Exception ID")
        table.add_column("Control")
        table.add_column("Approver")
        table.add_column("Expires at")
        table.add_column("Scope")
        now = datetime.now(tz=UTC)
        parseable = 0
        dormant = 0
        invalid = 0
        first_seen: dict[str, Path] = {}
        duplicates = 0
        for path in sorted(directory.rglob("*")):
            if path.suffix.lower() not in {".yaml", ".yml", ".json"} or not path.is_file():
                continue
            try:
                exc = parse_exception(path)
            except (ParseError, OSError) as err:
                invalid += 1
                report_error(
                    _file_prefix("Skipped", path, err),
                    err,
                    event="exception_invalid",
                    path=str(path),
                )
                continue
            # `run` applies only the first of two waivers sharing an id and
            # records the clash as a collection error; say so here as well.
            earlier = first_seen.setdefault(exc.exception_id, path)
            if earlier != path:
                duplicates += 1
                report_error(
                    f"Duplicate exception id {exc.exception_id} in {path} "
                    f"(first defined in {earlier}); `run` applies only one of them",
                    event="exception_duplicate",
                    path=str(path),
                )
            parseable += 1
            in_force = _in_force(exc, now)
            if not in_force:
                dormant += 1
            scope_bits: list[str] = []
            if exc.scope.application:
                scope_bits.append(f"app={exc.scope.application}")
            if exc.scope.release_id:
                scope_bits.append(f"release={exc.scope.release_id}")
            # Expiry is rendered on the date itself rather than in a sixth
            # column: an extra column squeezes the exception ID to unreadable
            # width on an 80-column terminal, and the state belongs to the date.
            expires_cell = exc.expires_at.isoformat()
            if now >= exc.expires_at:
                expires_cell = f"[status.warn]{expires_cell} (expired)[/status.warn]"
            elif now < exc.approved_at:
                expires_cell = (
                    f"[status.warn]{expires_cell} (not yet in effect until "
                    f"{exc.approved_at.isoformat()})[/status.warn]"
                )
            elif waiver_days(exc) > LONG_WAIVER_DAYS:
                expires_cell = (
                    f"[status.warn]{expires_cell} (lasts {waiver_days(exc)} days)[/status.warn]"
                )
            if is_json_logs():
                emit_event(
                    "exception_listed",
                    path=str(path),
                    exception=exc.model_dump(mode="json"),
                    in_force=in_force,
                    scope_evaluated=False,
                    warnings=coverage_warnings(exc),
                )
                continue
            table.add_row(
                escape(exc.exception_id),
                escape(exc.control_id),
                escape(exc.approver),
                expires_cell,
                escape(", ".join(scope_bits)) or "[status.warn]global[/status.warn]",
            )
        if is_json_logs():
            emit_event(
                "exceptions_summary",
                active=parseable - dormant,
                not_in_force=dormant,
                unparseable=invalid,
                duplicate_ids=duplicates,
                scope_evaluated=False,
            )
            if invalid or duplicates:
                raise typer.Exit(code=EXIT_INPUT_ERROR)
            return
        console.print(table)
        # "valid" used to mean "parsed", so an expired waiver was reported as
        # `1 valid · 0 invalid` — the opposite of what a reader needs, and this
        # command ships as a pre-commit hook. A waiver that is not in force is
        # now counted separately: the file is still well-formed, it just does
        # not waive anything. "not in force" rather than "expired" because a
        # waiver dated in the future is equally dormant, and calling that
        # "active" is what made this command disagree with the release gate.
        console.print(
            f"[count]{parseable - dormant}[/count] active · "
            f"[status.warn]{dormant}[/status.warn] not in force · "
            f"[status.warn]{invalid}[/status.warn] unparseable · "
            f"[status.warn]{duplicates}[/status.warn] duplicate id(s)"
        )
        console.print(
            '[muted]"Active" counts the approval window only. A waiver scoped to '
            "another application or release still shows as active here; scope is "
            "applied by `run` and `evaluate`.[/muted]"
        )
        # Like `validate`: a file that fails to parse, or an id defined twice,
        # is a failed validation (exit 3), so the pre-commit hook stops on it.
        if invalid or duplicates:
            raise typer.Exit(code=EXIT_INPUT_ERROR)
