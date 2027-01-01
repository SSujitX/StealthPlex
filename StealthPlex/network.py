from __future__ import annotations

from typing import Literal
from urllib.parse import quote, unquote, urlsplit

Failure = Literal["unreachable", "connect", "not_sent", "other"]

_CURL_UNREACHABLE = frozenset({5, 6, 7, 97})
_CURL_CONNECT = frozenset({35})


def classify_error(exc: BaseException) -> Failure:
    """Sort an error: site unreachable, connection glitch, option refused, anything else."""
    if isinstance(exc, TypeError) and "unexpected keyword argument" in str(exc):
        return "not_sent"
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
    user, password = parts.username or "", parts.password or ""
    if user:
        text = text.replace(f"{user}:{password}@", "***:***@").replace(f"//{user}:", "//***:")
    # A user name of one to three letters would also hit normal words.
    for secret in (password, user if len(user) > 3 else ""):
        plain = unquote(secret)
        for form in sorted({secret, plain, quote(plain, safe="")} - {""}, key=len, reverse=True):
            text = text.replace(form, "***")
    return text
