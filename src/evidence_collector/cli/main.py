"""Typer CLI for the Secure SDLC Evidence Collector.

This module is the console-script entrypoint registered as
``sdlc-evidence``. It builds the root :class:`typer.Typer` app, declares
the global ``--verbose`` / ``--json-logs`` / ``--version`` callback, and
delegates every command to a dedicated module under
:mod:`evidence_collector.cli.commands`. See
``docs/adr/0006-cli-command-modularization.md`` for the rationale.

External callers (tests, downstream tooling) keep importing :data:`app`
and :func:`_doctor_checks` from ``evidence_collector.cli.main``; both
are re-exported here so the previous import surface is preserved.
"""

from __future__ import annotations

import sys
from datetime import UTC, datetime
from typing import Annotated

from evidence_collector import __version__
from evidence_collector.cli._preflight import exit_on_missing_dependency, force_utf8_std_streams

# A missing third-party dependency fails right here, before any command can
# run. The guard turns that into one actionable line (exit 3) - or, for
# `doctor`, into its normal check table with the failed `Import:` row (exit 1) -
# instead of a raw traceback. It covers both the `sdlc-evidence` console script
# and `python -m evidence_collector.cli.main`, since both import this module.
with exit_on_missing_dependency():
    import typer

    from evidence_collector.cli._errors import error_console, print_traceback, report_error
    from evidence_collector.cli._exit_codes import EXIT_INPUT_ERROR
    from evidence_collector.cli._logging import configure_logging, emit_event
    from evidence_collector.cli._state import console, is_json_logs, set_json_logs
    from evidence_collector.cli._stderr import make_stderr_optional
    from evidence_collector.cli.commands import register_all
    from evidence_collector.cli.commands.doctor import doctor_checks as _doctor_checks
    from evidence_collector.parsers._common import ParseError, describe_failure

__all__ = ["_doctor_checks", "app", "main"]

app = typer.Typer(
    name="sdlc-evidence",
    help="Secure SDLC Evidence Collector — collect, evaluate and bundle release evidence.",
    no_args_is_help=False,
    add_completion=False,
)

register_all(app)


@app.callback(invoke_without_command=True)
def main_callback(
    ctx: typer.Context,
    verbose: Annotated[
        bool, typer.Option("--verbose", "-v", help="Enable verbose logging")
    ] = False,
    json_logs: Annotated[
        bool,
        typer.Option(
            "--json-logs",
            help=(
                "Emit machine-readable NDJSON events instead of Rich tables. "
                "Useful in CI; can also be set with SDLC_JSON_LOGS=1."
            ),
        ),
    ] = False,
    version: Annotated[bool, typer.Option("--version", help="Print version and exit")] = False,
) -> None:
    """Secure SDLC Evidence Collector CLI."""
    set_json_logs(json_logs)
    if version:
        if is_json_logs():
            emit_event("version", version=__version__)
        else:
            typer.echo(__version__)
        raise typer.Exit(code=0)
    configure_logging(verbose)
    if ctx.invoked_subcommand is None:
        typer.echo(ctx.get_help())
        raise typer.Exit(code=0)


# A command that could not run at all exits EXIT_INPUT_ERROR (3), deliberately
# distinct from the release-verdict codes. 0/1/2 mean ready/conditional/not_ready,
# so an unhandled exception exiting 1 — Click's default — was indistinguishable
# from a `conditional` verdict, and a pipeline following the documented gate
# semantics read a crash (with no bundle written) as "proceed with a warning".
# 3 is the input/IO failure code verify, compare and evaluate already used.

# The CLI framework exits 2 for every usage error: a rejected option value, an
# unknown flag, a missing argument, a path failing its `exists=` / `file_okay=`
# check. In this CLI 2 is a release verdict - `not_ready` - so a typo in
# `--fail-on`, or a directory passed where a bundle was expected, came back as
# "this release is not ready" and a pipeline gating on the documented codes
# acted on a verdict the tool never reached. The README states the contract
# plainly: every failure that is not a release verdict exits 3.
#
# `main` therefore runs the app with `standalone_mode=False` and chooses every
# code itself. Two earlier attempts leaned on the framework's internals and
# both broke on a version this machine did not have:
#
#   * rebinding `click.UsageError.exit_code` worked under typer 0.24 and was
#     silently ignored by 0.27;
#   * importing `click` at all fails under 0.27, which dropped the dependency
#     outright and vendors its own copy as `typer._click` - so `click.UsageError`
#     is not even the class that gets raised there.
#
# Nothing here names a framework exception class. A usage error is recognised
# by what it *offers*: an `exit_code` and a `show()` that renders the usage
# message, true of the Click-family exceptions in both layouts. The distinction
# only selects the message anyway, since an input error and a crash both exit 3
# under this project's taxonomy.


# An unreadable file and a failed write. The message says which file and why,
# so the class name and a traceback add nothing.
_INPUT_FAILURES = (ParseError, OSError)

# Options of the root command, which the commands themselves do not accept.
_ROOT_OPTIONS = ("--json-logs", "--verbose", "-v")


def _place_root_option(exc: Exception) -> None:
    """Say where a root option goes when it was given after the command."""
    option = getattr(exc, "option_name", None)
    if option in _ROOT_OPTIONS:
        message = str(getattr(exc, "message", exc)).rstrip(".")
        exc.message = (  # type: ignore[attr-defined]
            f"{message}. It goes before the command: sdlc-evidence {option} <command> ..."
        )


def _report_command_failure(exc: BaseException) -> None:
    """Print one actionable line for an unhandled exception, no raw traceback.

    The full traceback is still available behind ``--verbose``; without it the
    user got a Rich-rendered stack ending in a bare ``FileNotFoundError`` with
    the developer's absolute paths, and under ``--json-logs`` stdout stayed
    completely empty, breaking the NDJSON contract on the error path.
    """
    error_type = exc.__class__.__name__
    expected = isinstance(exc, _INPUT_FAILURES)
    if expected:
        report_error(describe_failure(exc), error_type=error_type)
    else:
        report_error(error_type, exc, error_type=error_type)
    verbose = any(flag in sys.argv for flag in ("-v", "--verbose"))
    if verbose:
        print_traceback(exc)
    elif not is_json_logs() and not expected:
        # `--verbose` is a global option: placed after the command name it is
        # rejected as unknown, so the hint spells out where it goes.
        error_console.print(
            "Re-run as `sdlc-evidence --verbose <command> ...` for the full traceback.",
            soft_wrap=True,
            markup=False,
        )


def main() -> None:
    """Console-script entrypoint."""
    force_utf8_std_streams()
    make_stderr_optional()
    set_json_logs("--json-logs" in sys.argv)
    # Print banner only when stdout is a TTY, to avoid polluting pipelines.
    if sys.stdout.isatty() and not is_json_logs():
        console.print(
            f"[brand]Secure SDLC Evidence Collector[/brand] v{__version__} · "
            f"started at {datetime.now(tz=UTC).isoformat()}"
        )
    try:
        # With `standalone_mode=False` the framework hands back the outcome
        # instead of exiting itself: an int for a deliberate exit - the verdict
        # codes from `typer.Exit`, and the 0 of `--help` and `--version` - or
        # None for a command that simply returned. Discarding that return value
        # turned every `not_ready` into a 0 while this was being written.
        outcome = app(standalone_mode=False)
    except Exception as exc:
        # The root callback turns JSON logs off when the flag follows the command.
        set_json_logs(is_json_logs() or "--json-logs" in sys.argv)
        _place_root_option(exc)
        show = getattr(exc, "show", None)
        if callable(show) and hasattr(exc, "exit_code") and not is_json_logs():
            show()
        else:
            _report_command_failure(exc)
        raise SystemExit(EXIT_INPUT_ERROR) from exc
    raise SystemExit(outcome if isinstance(outcome, int) else 0)


if __name__ == "__main__":
    main()
