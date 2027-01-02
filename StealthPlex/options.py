"""The options of one request."""

from __future__ import annotations

from typing import Any, TypedDict


class RequestOptions(TypedDict, total=False):
    """What a request may take, the same for Fetch and AsyncFetch; all of it is optional."""

    headers: dict[str, str]
    """Extra headers. The headers of a real browser are always sent."""
    cookies: dict[str, str]
    """Extra cookies. Those the site sets are kept and sent by themselves."""
    params: dict[str, Any]
    """Query parameters, added to the URL."""
    data: Any
    """Body of the request: a dict is sent as a form, str and bytes as they are."""
    json: Any
    """Body of the request, sent as JSON."""
    timeout: float
    """Seconds one fast request may take; 30 if not given."""
    allow_redirects: bool
    """False returns a redirect instead of following it."""
    proxy: str
    """Proxy for this request only, such as http://user:password@host:port."""
    headless: bool
    """True always hides the browser, False always shows it."""
