from __future__ import annotations

from typing import Literal
from urllib.parse import unquote, urlsplit

Failure = Literal["unreachable", "connect", "other"]

_CURL_UNREACHABLE = frozenset({5, 6, 7, 97})
_CURL_CONNECT = frozenset({35})


def classify_error(exc: BaseException) -> Failure:
    """Sort a network error: site unreachable, connection glitch, or anything else."""
    code = getattr(exc, "code", None)
    if isinstance(code, int):
        if code in _CURL_UNREACHABLE:
            return "unreachable"
        return "connect" if code in _CURL_CONNECT else "other"
    text = str(exc).lower()
    if "is_connect error" not in text:
        return "other"
    if "dns error" in text or "connectionrefused" in text:
        return "unreachable"
    return "connect"


def redact(text: str, proxy: str | None) -> str:
    """Remove the proxy user name and password from an error text."""
    if not proxy:
        return text
    parts = urlsplit(proxy if "://" in proxy else f"http://{proxy}")
    user = parts.username if len(parts.username or "") > 3 else None
    for secret in (parts.password, user):
        if secret:
            text = text.replace(secret, "***").replace(unquote(secret), "***")
    return text
