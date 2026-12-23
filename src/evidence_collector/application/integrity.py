"""The structural digest of a bundle.json file.

:mod:`evidence_collector.domain.digest` has the computation. This module reads
the file, and keeps the names that callers import from here.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from evidence_collector.application.bundle_file import read_json
from evidence_collector.domain.digest import (
    PATH_KEYS_IN_RAW,
    VOLATILE_CONTROL,
    VOLATILE_CRA,
    VOLATILE_CRA_REPORTING,
    VOLATILE_EVIDENCE,
    VOLATILE_TOP,
    VOLATILE_VULN_INTEL,
    normalize_bundle,
)
from evidence_collector.domain.models import EvidenceBundle

__all__ = [
    "PATH_KEYS_IN_RAW",
    "VOLATILE_CONTROL",
    "VOLATILE_CRA",
    "VOLATILE_CRA_REPORTING",
    "VOLATILE_EVIDENCE",
    "VOLATILE_TOP",
    "VOLATILE_VULN_INTEL",
    "normalize_bundle",
    "structural_sha256",
]


def structural_sha256(bundle_path: Path, *, validate_schema: bool = False) -> str:
    """Return the structural SHA-256 of a bundle JSON file."""
    data = read_json(bundle_path)
    if validate_schema:
        EvidenceBundle.model_validate(data)
    if not isinstance(data, dict):
        raise ValueError("the bundle must be a JSON object")
    return hashlib.sha256(normalize_bundle(data)).hexdigest()
