"""Headers a browser would send: opening a page, sending a form and calling an API differ."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from StealthPlex.cookies import site_of

Headers = dict[str, str | None]

# What a browser sends when the script of a page calls an API. None takes a header away.
_API: Headers = {
    "Accept": "*/*",
    "Sec-Fetch-Mode": "cors",
    "Sec-Fetch-Dest": "empty",
    "Sec-Fetch-User": None,
    "Upgrade-Insecure-Requests": None,
    "Priority": "u=1, i",
}


def _origin(url: str) -> str:
    """Return scheme, host and port of a URL; empty for the Origin "null" of a browser."""
    parts = urlsplit(url)
    if not parts.scheme or not parts.netloc:
        return ""
    return f"{parts.scheme}://{parts.netloc.rpartition('@')[2].lower()}"


def _is_api(method: str, own: dict[str, str], json: Any) -> bool:
    """True if in a browser only a script could send this request."""
    kinds = f"{own.get('accept', '')} {own.get('content-type', '')}".lower()
    if json is not None or "json" in kinds or "x-requested-with" in own:
        return True
    return method not in ("GET", "HEAD", "POST")


def natural_headers(
    method: str, url: str, headers: dict[str, str] | None, *, json: Any = None
) -> Headers | None:
    """Add to the caller's headers what a browser sends with this kind of request."""
    own = {name.lower(): value for name, value in (headers or {}).items()}
    api = _is_api(method, own, json)
    came_from = own.get("origin") or own.get("referer")
    if not api and method != "POST" and not came_from:
        return headers
    here = _origin(url)
    start = _origin(came_from) if came_from else here
    if start == here:
        relation = "same-origin"
    else:
        relation = "same-site" if site_of(start) == site_of(url) else "cross-site"
    added: Headers = {**(_API if api else {}), "Sec-Fetch-Site": relation}
    if not start:
        return {k: v for k, v in added.items() if k.lower() not in own} | (headers or {})
    added["Referer"] = f"{start}/"
    if method not in ("GET", "HEAD") or (api and start != here):
        added["Origin"] = start
    return {k: v for k, v in added.items() if k.lower() not in own} | (headers or {})
