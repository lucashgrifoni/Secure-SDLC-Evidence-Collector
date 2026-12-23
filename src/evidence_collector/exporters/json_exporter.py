"""JSON exporter for the evidence bundle.

The keys are sorted and the timestamps are ISO 8601, so one bundle always gives
the same bytes. Two runs on the same inputs do not: each has its own times and
``bundle_id``, which the structural digest of ``verify`` leaves out.
"""

from __future__ import annotations

import json
from pathlib import Path

from evidence_collector.domain.models import EvidenceBundle
from evidence_collector.exporters._atomic import write_atomic


def bundle_to_json(bundle: EvidenceBundle) -> str:
    payload = bundle.model_dump(mode="json", by_alias=True)
    return json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True)


def export_json(bundle: EvidenceBundle, output_path: str | Path) -> Path:
    return write_atomic(Path(output_path).expanduser(), bundle_to_json(bundle) + "\n")
