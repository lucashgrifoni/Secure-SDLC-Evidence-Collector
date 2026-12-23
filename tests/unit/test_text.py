"""Text from an input file is Unicode, however the file spells it."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from evidence_collector.parsers._common import load_json, load_yaml_or_json, split_json_lines
from evidence_collector.parsers.attestation import parse_attestation

_EMOJI = "\U0001f44d"
_ESCAPED = r"\ud83d\udc4d"
_HALF = r"\ud83d"

_TEXTS = [
    pytest.param(f"ok {_ESCAPED}", f"ok {_EMOJI}", id="a pair is one character"),
    pytest.param(f"{_HALF} ok", "\ufffd ok", id="half of a pair, at the start"),
    pytest.param(f"ok {_HALF}", "ok \ufffd", id="half of a pair, at the end"),
    pytest.param(f"{_HALF}{_ESCAPED}", f"\ufffd{_EMOJI}", id="half of a pair, then a pair"),
    pytest.param(r"\udc4d\ud83d", "\ufffd\ufffd", id="the halves in the wrong order"),
    pytest.param(r"\UD83D", None, id="not an escape"),
    pytest.param(r"\\ud83d", r"\ud83d", id="an escaped backslash, then plain text"),
    pytest.param(r"\\\ud83d", "\\\ufffd", id="an escaped backslash, then half of a pair"),
    pytest.param(r"\u00e9\n\"", 'é\n"', id="other escapes"),
]


@pytest.mark.parametrize(("written", "read"), [p for p in _TEXTS if p.values[1] is not None])
def test_json_text_is_read_the_same_by_both_readers(
    tmp_path: Path, written: str, read: str
) -> None:
    """An attestation in JSON goes through the YAML reader, and a report does not."""
    text = f'{{"key {written}": ["{written}", {{"in": "{written}"}}]}}'
    path = tmp_path / "file.json"
    path.write_text(text, encoding="utf-8")
    expected = {f"key {read}": [read, {"in": read}]}

    assert load_json(path) == expected
    assert load_yaml_or_json(path) == expected
    assert split_json_lines([text]).records == [expected]


def test_a_json_attestation_can_hold_an_emoji(tmp_path: Path) -> None:
    """`json.dumps` writes every character outside ASCII as an escape."""
    path = tmp_path / "attestation.json"
    record = {
        "evidence_type": "release_approval",
        "producer": "AppSec",
        "subject_ref": "app",
        "status": "completed",
        "summary": f"Approved {_EMOJI}",
        "metadata": {"note": _EMOJI},
    }
    path.write_text(json.dumps(record), encoding="utf-8")
    assert _ESCAPED in path.read_text(encoding="utf-8")

    parsed = parse_attestation(path)

    assert parsed.summary == f"Approved {_EMOJI}"
    assert parsed.metadata["note"] == _EMOJI
