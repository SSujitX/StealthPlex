from __future__ import annotations

import re
from typing import Literal
from urllib.parse import quote, unquote

Failure = Literal["unreachable", "connect", "dropped", "not_sent", "other"]

_CURL_UNREACHABLE = frozenset({5, 6, 7, 97})
_CURL_CONNECT = frozenset({35, 96})
# The connection broke after the request went out, often because it was kept open too long.
_CURL_DROPPED = frozenset({16, 18, 52, 55, 56, 92, 95})
_WREQ_DROPPED = ("incompletemessage", "incompletebody", "connectionreset", "connectionaborted")


def classify_error(exc: BaseException) -> Failure:
    """Sort an error: unreachable, no or a broken connection, option refused, anything else."""
    if isinstance(exc, TypeError) and "unexpected keyword argument" in str(exc):
        return "not_sent"
    code = getattr(exc, "code", None)
    if isinstance(code, int):
        if code in _CURL_UNREACHABLE:
            return "unreachable"
        if code in _CURL_DROPPED:
            return "dropped"
        return "connect" if code in _CURL_CONNECT else "other"
    text = str(exc).lower()
    if "is_connect error" not in text:
        return "dropped" if any(part in text for part in _WREQ_DROPPED) else "other"
    if "dns error" in text or "connectionrefused" in text:
        return "unreachable"
    return "connect"


def followed_redirect(exc: BaseException) -> bool:
    """True when the site had answered with a redirect before the error came."""
    source = getattr(exc, "response", None) or exc
    return bool(getattr(source, "redirect_count", 0))


def redact(text: str, proxy: str | None) -> str:
    """Remove the proxy user name and password from an error text."""
    if not proxy:
        return text
    # urlsplit would end the address at a "#", "?" or "/" inside the password. An "@" may stand
    # in the password or behind the address, so the login may end at any of them.
    address = proxy.rpartition("://")[2]
    logins = [address[: found.start()] for found in re.finditer("@", address)]
    whole = {part.rpartition("@")[0] for part in (address, address.partition("/")[0])}
    secrets: list[tuple[str, bool]] = []
    for login in reversed(logins):
        user, _, password = login.partition(":")
        secrets += [(password, login not in whole), (user, True)]
    for secret, in_words in secrets:
        plain = unquote(secret)
        forms = {secret, plain, quote(plain, safe=""), quote(plain)} - {""}
        for form in sorted(forms, key=len, reverse=True):
            pattern = re.escape(form)
            if in_words and len(plain) <= 3:
                # So short a text would also hit parts of normal words.
                pattern = rf"(?<![a-z0-9]){pattern}(?![a-z0-9])"
            text = re.sub(pattern, "***", text, flags=re.IGNORECASE)
    return text
