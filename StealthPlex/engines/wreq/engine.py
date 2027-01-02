from __future__ import annotations

import datetime
import re
from collections.abc import Iterable
from dataclasses import dataclass
from functools import lru_cache
from typing import TYPE_CHECKING, Any

from StealthPlex.browsers import with_params
from StealthPlex.chrome import as_chrome, header_order, whole_request
from StealthPlex.cookies import cookies_of_answer, parse_set_cookies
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
    from wreq import Client as AsyncClient
    from wreq.blocking import Client as BlockingClient
    from wreq.blocking import Response as WreqResponse


def _text(raw: Any) -> str:
    """Decode a header name or value, which wreq returns as bytes."""
    return raw if isinstance(raw, str) else bytes(raw).decode("latin-1")


def _normalize_headers(headers: Any) -> dict[str, str]:
    """Convert a wreq HeaderMap to a plain dict; repeated headers are joined."""
    if headers is None:
        return {}
    names = dict.fromkeys(_text(name) for name in headers.keys())
    return {name: ", ".join(_text(v) for v in headers.get_all(name)) for name in names}


def _set_cookies(headers: Any, url: str) -> list[Cookie]:
    """Return the cookies one response of the chain has set."""
    return parse_set_cookies([_text(v) for v in headers.get_all("set-cookie")], url)


def response_from_wreq(
    upstream: WreqResponse,
    *,
    engine: EngineId = "wreq",
    attempts: tuple[str, ...] = (),
    on_the_way: Iterable[Cookie] = (),
    body: tuple[bytes, str] | None = None,
) -> Response:
    """Build StealthPlex Response from a wreq response and the cookies of redirects."""
    content, text = body or (bytes(upstream.bytes()), upstream.text())
    steps = [(step.headers, str(step.previous)) for step in upstream.history]
    steps.append((upstream.headers, str(upstream.url)))
    received = (*on_the_way, *(c for headers, url in steps for c in _set_cookies(headers, url)))
    status = upstream.status
    status = status.as_int() if hasattr(status, "as_int") else int(status)
    return Response(
        status_code=status,
        headers=_normalize_headers(upstream.headers),
        content=content,
        text=text,
        url=str(upstream.url),
        cookies=cookies_of_answer(received, str(upstream.url)),
        engine=engine,
        handle=upstream,
        attempts=attempts,
        cookie_list=received,
    )


@lru_cache(maxsize=2)
def _latest_wreq_emulation(family: str = "chrome") -> Any:
    """Find the newest emulation of a browser family in wreq.Emulation."""
    import wreq

    best_ver, best_emu = 0, wreq.Emulation.Chrome131
    for name in dir(wreq.Emulation):
        m = re.fullmatch(rf"{family.capitalize()}(\d+)", name)
        if m and int(m.group(1)) > best_ver:
            best_ver = int(m.group(1))
            best_emu = getattr(wreq.Emulation, name)
    return best_emu


@dataclass(slots=True)
class _Call:
    """One request in the words of wreq, and the redirects it went through."""

    method: Any
    url: str
    options: dict[str, Any]
    hops: list[str]
    on_the_way: list[Cookie]


def _call(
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
) -> _Call:
    """Translate one request into the arguments of wreq."""
    from wreq import Method, Proxy
    from wreq.cookie import Cookie as WreqCookie
    from wreq.cookie import Jar
    from wreq.redirect import Policy as Redirects

    skip = BROWSER_OPTIONS | {"stream", "allow_redirects"}
    req_kwargs: dict[str, Any] = {k: v for k, v in kwargs.items() if k not in skip}
    follow = kwargs.get("allow_redirects") is not False
    hops: list[str] = []
    on_the_way: list[Cookie] = []

    def next_hop(attempt: Any) -> Any:
        """Follow up to 30 redirects, note them and keep their cookies."""
        hops.append(attempt.next)
        on_the_way.extend(_set_cookies(attempt.headers, str(attempt.previous[-1])))
        return attempt.follow() if len(hops) <= 30 else attempt.error("too many redirects")

    rule = Redirects.custom(next_hop) if follow else Redirects.none()
    req_kwargs.setdefault("redirect", rule)
    # The client is a Chrome by itself; naming one again would bring its headers back.
    ours = "emulation" not in req_kwargs
    firefox = ours and identity is not None and identity.family == "firefox"
    if firefox:
        req_kwargs["emulation"] = _latest_wreq_emulation("firefox")
    if identity is not None:
        headers = merge_identity(headers, identity)
    elif ours:
        headers = as_chrome(headers)
    if ours:
        req_kwargs.setdefault("orig_headers", header_order(headers, firefox=firefox))
    if headers is not None:
        sent = {k: v for k, v in headers.items() if v is not None}
        if ours and "default_headers" not in req_kwargs and (firefox or len(sent) < len(headers)):
            # wreq cannot take away one header of a browser, only those of all browsers.
            req_kwargs["default_headers"] = False
            sent = whole_request(headers, firefox=firefox)
        req_kwargs["headers"] = sent
    if proxy is not None:
        req_kwargs["proxy"] = Proxy.all(proxy)
    if json is not None:
        req_kwargs["json"] = json
    if data is not None:
        form = isinstance(data, (dict, list, tuple))
        req_kwargs["form" if form else "body"] = data
    seconds = HTTP_TIMEOUT if timeout is None else timeout
    req_kwargs["timeout"] = datetime.timedelta(seconds=seconds)
    jar = Jar()
    for item in cookie_list:
        scheme = "https" if item.secure else "http"
        domain = None if item.host_only else item.domain
        host = f"[{item.domain}]" if ":" in item.domain else item.domain
        jar.add(
            WreqCookie(item.name, item.value, domain, item.path, secure=item.secure),
            f"{scheme}://{host}{item.path}",
        )
    for name, value in (cookies or {}).items():
        jar.add(WreqCookie(str(name), str(value), path="/"), url)
    req_kwargs["cookie_provider"] = jar
    # The "query" of wreq would replace the parameters that are in the URL already.
    target = with_params(url, params)
    return _Call(getattr(Method, method.upper()), target, req_kwargs, hops, on_the_way)


def _client_options() -> dict[str, Any]:
    """Return the settings of both clients."""
    return {
        "emulation": _latest_wreq_emulation(),
        "connect_timeout": datetime.timedelta(seconds=CONNECT_TIMEOUT),
    }


class WreqEngine:
    """wreq engine adapter with a blocking and an async client."""

    def __init__(self) -> None:
        self._client: BlockingClient | None = None
        self._async_client: AsyncClient | None = None

    @property
    def id(self) -> EngineId:
        return "wreq"

    @property
    def client(self) -> BlockingClient:
        """Return wreq blocking Client with latest Chrome emulation."""
        if self._client is None:
            from wreq.blocking import Client

            self._client = Client(**_client_options())
        return self._client

    @property
    def async_client(self) -> AsyncClient:
        """Return the async wreq Client, which works in every event loop."""
        if self._async_client is None:
            from wreq import Client

            self._async_client = Client(**_client_options())
        return self._async_client

    @property
    def kind(self) -> EngineKind:
        """Return engine kind http."""
        return "http"

    def installed(self) -> bool:
        """Return True when wreq package is installed."""
        return is_importable("wreq")

    def request(self, method: str, url: str, **options: Any) -> Response:
        """Send one request; for the options see Engine.request."""
        call = _call(method, url, **options)
        try:
            upstream = self.client.request(call.method, call.url, **call.options)
        except Exception as exc:
            exc.redirect_count = len(call.hops)
            raise
        return response_from_wreq(upstream, attempts=(self.id,), on_the_way=call.on_the_way)

    async def arequest(self, method: str, url: str, **options: Any) -> Response:
        """Send one request without blocking the event loop."""
        call = _call(method, url, **options)
        try:
            upstream = await self.async_client.request(call.method, call.url, **call.options)
        except Exception as exc:
            exc.redirect_count = len(call.hops)
            raise
        body = (bytes(await upstream.bytes()), await upstream.text())
        return response_from_wreq(
            upstream, attempts=(self.id,), on_the_way=call.on_the_way, body=body
        )

    def close(self) -> None:
        """Close both clients."""
        for client in (self._client, self._async_client):
            if client is not None:
                client.close()
        self._client = self._async_client = None

    async def aclose(self) -> None:
        """Close both clients."""
        self.close()
