"""Text from outside that Python holds and UTF-8 cannot.

A character past U+FFFF, such as an emoji, can be written as two escapes: a
surrogate pair. Half of a pair is no character. It comes from a text that was cut
in the middle, and it is also how Python shows a byte of a file name that is not
UTF-8. The bundle and the reports are UTF-8, so neither can be written as it is.
A leaf module, so the readers and the models can share it.
"""

from __future__ import annotations

import json
import re
from typing import Any

__all__ = ["load_json_text", "well_formed"]

_SURROGATE = re.compile(r"[\ud800-\udfff]")
_SURROGATE_ESCAPE = re.compile(r"\\u[dD][89a-fA-F]")
# One escape of a JSON string. The group is half of a surrogate pair.
_JSON_ESCAPE = re.compile(
    r"\\(?:u[dD][89abAB][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2}"
    r"|(u[dD][89a-fA-F][0-9a-fA-F]{2})"
    r"|.)",
    re.DOTALL,
)


def well_formed(text: str) -> str:
    """Join each surrogate pair in `text` and put U+FFFD in place of half of one."""
    if _SURROGATE.search(text) is None:
        return text
    return text.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")


def load_json_text(text: str | bytes) -> Any:
    """``json.loads``, with U+FFFD in place of half of a surrogate pair.

    The replacement has the length of the escape, so an error still names the
    right column.
    """
    if isinstance(text, bytes):
        text = well_formed(text.decode(json.detect_encoding(text), "surrogatepass"))
    if _SURROGATE_ESCAPE.search(text):
        text = _JSON_ESCAPE.sub(lambda escape: r"\ufffd" if escape[1] else escape[0], text)
    return json.loads(text)
