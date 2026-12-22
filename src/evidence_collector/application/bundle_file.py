"""Read the JSON files the collector writes: ``bundle.json`` and the evidence file.

One decoder for the commands and for the structural digest, so a file cannot
mean one thing to ``verify`` and another to the command that uses it next.
"""

from __future__ import annotations

import json
import logging
from collections import Counter
from pathlib import Path
from typing import Any

from evidence_collector.domain.models import EvidenceBundle

logger = logging.getLogger(__name__)

# A crafted file can repeat any number of keys of any length; the warning
# only has to say what to look for.
_KEYS_SHOWN = 5
_KEY_LENGTH_SHOWN = 80


def quote_keys(keys: set[str]) -> str:
    """List ``keys`` for a message: escaped, sorted, and cut to a readable length."""
    shown = ", ".join(repr(key[:_KEY_LENGTH_SHOWN]) for key in sorted(keys)[:_KEYS_SHOWN])
    return f"{shown} and {len(keys) - _KEYS_SHOWN} more" if len(keys) > _KEYS_SHOWN else shown


def read_json(path: Path) -> Any:
    """Decode ``path``, warning about keys that appear twice in one object.

    JSON does not say which value of a repeated key counts. This decoder keeps
    the last one, but a reader that keeps the first (or a ``grep``) can see
    ``not_ready`` in a file whose digest matches a ``ready`` bundle.
    """
    if path.is_dir():
        # Windows reports a directory as "Permission denied".
        raise IsADirectoryError("it is a directory, not a file")
    repeated: set[str] = set()

    def build_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result = dict(pairs)
        if len(result) != len(pairs):
            counts = Counter(name for name, _ in pairs)
            repeated.update(name for name, count in counts.items() if count > 1)
        return result

    data = json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=build_object)
    if repeated:
        logger.warning(
            "%s repeats the JSON key(s) %s inside one object. The last value is the one "
            "used; another reader may use the first.",
            path,
            quote_keys(repeated),
        )
    return data


def load_bundle(path: str | Path) -> EvidenceBundle:
    """Read and validate a ``bundle.json``."""
    return EvidenceBundle.model_validate(read_json(Path(path)))
