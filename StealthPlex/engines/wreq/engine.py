from __future__ import annotations

import datetime
import re
from functools import lru_cache
from typing import TYPE_CHECKING, Any

from StealthPlex.cookies import parse_set_cookies
from StealthPlex.engines.base import (
    BROWSER_OPTIONS,
    HTTP_TIMEOUT,
    is_importable,
    merge_identity,
)
from StealthPlex.identity import Cookie, Identity
from StealthPlex.response import Response
from StealthPlex.types import EngineId, EngineKind

if TYPE_CHECKING:
    from wreq.blocking import Client as BlockingClient
    from wreq.blocking import Response as WreqResponse


def _blocking_client() -> type[BlockingClient]:
    from wreq.blocking import Client

    return Client


def _text(raw: Any) -> str:
    """Decode a header name or value, which wreq returns as bytes."""
    return raw if isinstance(raw, str) else bytes(raw).decode("latin-1")


def _normalize_headers(headers: Any) -> dict[str, str]:
    """Convert a wreq HeaderMap to a plain dict; repeated headers are joined."""
    if headers is None:
        return {}
    names = dict.fromkeys(_text(name) for name in headers.keys())
    return {name: ", ".join(_text(v) for v in headers.get_all(name)) for name in names}


def _received_cookies(upstream: WreqResponse, url: str) -> tuple[Cookie, ...]:
    """Collect cookies of the whole redirect chain, each with its own scope."""
    steps = [(str(step.previous), step.headers) for step in upstream.history]
    found: list[Cookie] = []
    for source, headers in (*steps, (url, upstream.headers)):
        found += parse_set_cookies([_text(v) for v in headers.get_all("set-cookie")], source)
    return tuple(found)


def response_from_wreq(
    upstream: WreqResponse,
    *,
    engine: EngineId = "wreq",
    attempts: tuple[str, ...] = (),
) -> Response:
    """Build StealthPlex Response from wreq blocking Response."""
    content = upstream.bytes()
    received = _received_cookies(upstream, str(upstream.url))
    status = upstream.status
    status = status.as_int() if hasattr(status, "as_int") else int(status)
    return Response(
        status_code=status,
        headers=_normalize_headers(upstream.headers),
        content=content,
        text=upstream.text(),
        url=str(upstream.url),
        cookies={cookie.name: cookie.value for cookie in received},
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


class WreqEngine:
    """wreq engine adapter; blocking.Client for StealthPlex fallback chain."""

    def __init__(self) -> None:
        self._client: BlockingClient | None = None

    @property
    def id(self) -> EngineId:
        return "wreq"

    @property
    def client(self) -> BlockingClient:
        """Return wreq blocking Client with latest Chrome emulation."""
        if self._client is None:
            self._client = _blocking_client()(
                emulation=_latest_wreq_emulation(),
            )
        return self._client

    @property
    def kind(self) -> EngineKind:
        """Return engine kind http."""
        return "http"

    def installed(self) -> bool:
        """Return True when wreq package is installed."""
        return is_importable("wreq")

    def request(
        self,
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
    ) -> Response:
        """Perform HTTP request via wreq.blocking.Client."""
        from wreq import Method, Proxy
        from wreq.cookie import Cookie as WreqCookie
        from wreq.cookie import Jar
        from wreq.redirect import Policy as Redirects

        method_map = {
            "GET": Method.GET,
            "POST": Method.POST,
            "PUT": Method.PUT,
            "PATCH": Method.PATCH,
            "DELETE": Method.DELETE,
            "HEAD": Method.HEAD,
            "OPTIONS": Method.OPTIONS,
            "TRACE": Method.TRACE,
        }
        wreq_method = method_map.get(method.upper(), Method.GET)
        skip = BROWSER_OPTIONS | {"stream", "allow_redirects"}
        req_kwargs: dict[str, Any] = {k: v for k, v in kwargs.items() if k not in skip}
        follow = kwargs.get("allow_redirects") is not False
        req_kwargs.setdefault("redirect", Redirects.limited(30) if follow else Redirects.none())
        headers = merge_identity(headers, identity)
        if identity is not None:
            req_kwargs.setdefault("emulation", _latest_wreq_emulation(identity.family))
        if headers is not None:
            req_kwargs["headers"] = headers
        if proxy is not None:
            req_kwargs["proxy"] = Proxy.all(proxy)
        if json is not None:
            req_kwargs["json"] = json
        if data is not None:
            form = isinstance(data, (dict, list, tuple))
            req_kwargs["form" if form else "body"] = data
        if params is not None:
            req_kwargs["query"] = params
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

        upstream = self.client.request(wreq_method, url, **req_kwargs)
        return response_from_wreq(upstream, attempts=(self.id,))
