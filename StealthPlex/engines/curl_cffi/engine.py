from __future__ import annotations

import asyncio
import sys
from typing import TYPE_CHECKING, Any
from weakref import WeakKeyDictionary

from StealthPlex.chrome import as_chrome, header_order
from StealthPlex.cookies import cookie_jar, cookies_of_answer, parse_set_cookies
from StealthPlex.engines.base import (
    BROWSER_OPTIONS,
    CONNECT_TIMEOUT,
    HTTP_TIMEOUT,
    is_importable,
    merge_identity,
)
from StealthPlex.identity import Cookie, Identity
from StealthPlex.response import Response
from StealthPlex.types import EngineId, EngineKind

if TYPE_CHECKING:
    from curl_cffi.requests import AsyncSession, Session
    from curl_cffi.requests import Response as CurlResponse

# Requests one async client sends at the same time; more of them wait for their turn.
# Windows can watch only 512 connections in one event loop.
_MOST_AT_ONCE = 400 if sys.platform == "win32" else 1000


def _normalize_headers(headers: Any) -> dict[str, str]:
    """Convert curl_cffi headers mapping to plain str dict."""
    if headers is None:
        return {}
    return {str(key): str(value) for key, value in headers.items()}


def response_from_curl(
    upstream: CurlResponse,
    *,
    engine: EngineId = "curl_cffi",
    attempts: tuple[str, ...] = (),
) -> Response:
    """Build StealthPlex Response from curl_cffi Response; upstream raw response object."""
    content: bytes = upstream.content or b""
    received = _received_cookies(upstream)
    return Response(
        status_code=int(upstream.status_code),
        headers=_normalize_headers(upstream.headers),
        content=content,
        text=content.decode(upstream.encoding or "utf-8", errors="replace"),
        url=str(upstream.url),
        cookies=cookies_of_answer(received, str(upstream.url)),
        engine=engine,
        handle=upstream,
        attempts=attempts,
        cookie_list=received,
    )


def _received_cookies(upstream: CurlResponse) -> tuple[Cookie, ...]:
    """Collect cookies of the whole redirect chain, each with its own scope."""
    found: list[Cookie] = []
    for step in (*upstream.history, upstream):
        found += parse_set_cookies(step.headers.get_list("set-cookie"), str(step.url))
    return tuple(found)


def _time_limits(timeout: Any) -> Any:
    """Split the seconds of a request, so that a dead host is noticed after ten."""
    if not isinstance(timeout, (int, float)):
        return timeout
    connect = min(CONNECT_TIMEOUT, timeout)
    return (connect, timeout - connect)


def _arguments(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
    data: Any = None,
    json: Any = None,
    timeout: float | None = None,
    proxy: str | None = None,
    cookie_list: tuple[Cookie, ...] = (),
    identity: Identity | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    """Translate one request into the arguments of curl_cffi; kwargs go through unchanged."""
    for name in (*BROWSER_OPTIONS, "stream"):
        kwargs.pop(name, None)
    if identity is not None:
        # curl_cffi takes the plain name of a browser for its newest version.
        kwargs.setdefault("impersonate", identity.family)
        headers = merge_identity(headers, identity)
    elif "impersonate" not in kwargs:
        kwargs["impersonate"] = "chrome"
        headers = as_chrome(headers)
    if url[:7].lower() == "http://":
        # curl would offer HTTP/2 here with two headers that no browser sends.
        kwargs.setdefault("http_version", "v2tls")
    if kwargs.get("impersonate") == "chrome":
        kwargs.setdefault("extra_fp", {"header_order": ",".join(header_order(headers))})
    if proxy is not None:
        kwargs["proxy"] = proxy
    return {
        "method": method.upper(),
        "url": url,
        "headers": headers,
        "cookies": cookie_jar(url, cookies, cookie_list),
        "params": params,
        "data": data,
        "json": json,
        "timeout": _time_limits(HTTP_TIMEOUT if timeout is None else timeout),
        **kwargs,
    }


class CurlCffiEngine:
    """curl_cffi engine adapter; one Session, and one AsyncSession per event loop."""

    def __init__(self) -> None:
        self._session: Session | None = None
        self._async_sessions: WeakKeyDictionary[asyncio.AbstractEventLoop, AsyncSession] = (
            WeakKeyDictionary()
        )

    @property
    def id(self) -> EngineId:
        """Return engine identifier curl_cffi."""
        return "curl_cffi"

    @property
    def session(self) -> Session:
        """Return curl_cffi Session with latest Chrome impersonation."""
        if self._session is None:
            from curl_cffi.requests import Session

            self._session = Session(impersonate="chrome", discard_cookies=True)
        return self._session

    @property
    def async_session(self) -> AsyncSession:
        """Return the AsyncSession of the running event loop."""
        loop = asyncio.get_running_loop()
        session = self._async_sessions.get(loop)
        if session is None:
            from curl_cffi.requests import AsyncSession

            session = self._async_sessions[loop] = AsyncSession(
                impersonate="chrome",
                discard_cookies=True,
                max_clients=_MOST_AT_ONCE,
            )
        return session

    @property
    def kind(self) -> EngineKind:
        """Return engine kind http."""
        return "http"

    def installed(self) -> bool:
        """Return True when curl-cffi package is installed."""
        return is_importable("curl_cffi")

    def request(self, method: str, url: str, **options: Any) -> Response:
        """Send one request; for the options see Engine.request."""
        upstream = self.session.request(**_arguments(method, url, **options))
        return response_from_curl(upstream, attempts=(self.id,))

    async def arequest(self, method: str, url: str, **options: Any) -> Response:
        """Send one request without blocking the event loop."""
        upstream = await self.async_session.request(**_arguments(method, url, **options))
        return response_from_curl(upstream, attempts=(self.id,))

    def close(self) -> None:
        """Close the connections of the sync session."""
        if self._session is not None:
            self._session.close()
            self._session = None

    async def aclose(self) -> None:
        """Close the connections of the running event loop."""
        session = self._async_sessions.pop(asyncio.get_running_loop(), None)
        if session is not None:
            await session.close()
