"""The HTTP client of the code host collectors.

httpx quotes what it cannot use, and the terminal shows it: the whole header of a token
with a line break, in its error and in the debug log of its transport, and a part of the
password of a proxy URL. So both are checked here, and an error names the variable only.
"""

from __future__ import annotations

import re

import httpx

_TIMEOUT = httpx.Timeout(10.0, read=15.0)
_VISIBLE_ASCII = re.compile("[!-~]*")


class CodeHostError(OSError):
    """A code host refused a request, did not answer it, or could not be asked."""


def checked_token(variable: str, token: str | None) -> str:
    """Return ``token`` without the blanks around it."""
    token = (token or "").strip()
    if not _VISIBLE_ASCII.fullmatch(token):
        raise CodeHostError(
            f"{variable} has a character that a token cannot have, such as a line break or a space"
        )
    return token


def api_client(base_url: str, headers: dict[str, str]) -> httpx.Client:
    """Return a client for ``base_url``, through the proxy that the environment sets."""
    address = httpx.URL(base_url)
    try:
        return httpx.Client(base_url=address, timeout=_TIMEOUT, headers=headers)
    except httpx.InvalidURL:
        raise CodeHostError(
            "the proxy settings cannot be read. Check HTTPS_PROXY, HTTP_PROXY, ALL_PROXY and "
            "NO_PROXY: a special character in a user or a password has to be percent-encoded"
        ) from None
