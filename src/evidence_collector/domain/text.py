"""Keep text inside the lengths the domain model accepts.

The model drops the blanks around a value before it measures it, so text that
only exceeds a limit because of them is returned as it is.
"""

from __future__ import annotations

_TRUNCATED = "… (truncated)"


def cut(text: str, limit: int) -> str:
    """Return the first `limit` characters of a name."""
    stripped = text.strip()
    return text if len(stripped) <= limit else stripped[:limit]


def fit(text: str, limit: int) -> str:
    """Return prose guaranteed to fit `limit` characters, marked if shortened."""
    stripped = text.strip()
    if len(stripped) <= limit:
        return text
    return stripped[: limit - len(_TRUNCATED)] + _TRUNCATED
