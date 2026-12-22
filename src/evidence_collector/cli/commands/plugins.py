"""``sdlc-evidence plugins`` — list discovered parser/collector plugins."""

from __future__ import annotations

import typer
from rich.table import Table

from evidence_collector.cli._logging import emit_event
from evidence_collector.cli._state import console, is_json_logs
from evidence_collector.cli._text import escape


def register(app: typer.Typer) -> None:
    """Attach the ``plugins`` command to ``app``."""

    @app.command("plugins")
    def cmd_plugins() -> None:
        """List parser and collector plugins registered via entry-points."""
        from evidence_collector.plugins import list_plugins

        listing = list_plugins()
        if is_json_logs():
            emit_event("plugins_listed", plugins=listing)
            return
        table = Table(title="Discovered plugins", show_header=True)
        table.add_column("Group")
        table.add_column("Names", overflow="fold")
        for group, names in listing.items():
            table.add_row(group, escape(", ".join(names)) if names else "[muted]<none>[/muted]")
        console.print(table)
        console.print(
            "[muted]See https://lucashgrifoni.github.io/Secure-SDLC-Evidence-Collector/docs/plugins/ "
            "for how to register custom parsers and collectors.[/muted]"
        )
