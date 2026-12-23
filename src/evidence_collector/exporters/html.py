"""HTML summary exporter."""

from __future__ import annotations

from pathlib import Path

from evidence_collector import __version__
from evidence_collector.domain.digest import bundle_sha256
from evidence_collector.domain.models import EvidenceBundle
from evidence_collector.exporters._atomic import write_atomic
from evidence_collector.exporters._jinja import get_environment


def bundle_to_html(bundle: EvidenceBundle, version: str = __version__) -> str:
    """Render summary.html. ``version`` is the collector version that it names."""
    env = get_environment()
    template = env.get_template("summary.html.j2")
    return template.render(
        bundle=bundle,
        collector_version=version,
        bundle_digest=f"sha256:{bundle_sha256(bundle)}",
    )


def export_html(bundle: EvidenceBundle, output_path: str | Path) -> Path:
    return write_atomic(Path(output_path).expanduser(), bundle_to_html(bundle))
