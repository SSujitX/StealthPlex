from __future__ import annotations

from typing import TYPE_CHECKING, Any

from StealthPlex.cookies import cookie_jar, cookies_from_browser
from StealthPlex.engines.base import BROWSER_OPTIONS, is_importable, merge_identity
from StealthPlex.identity import Cookie, Identity
from StealthPlex.response import Response
from StealthPlex.types import EngineId, EngineKind

if TYPE_CHECKING:
    from requests import Response as RequestsResponse

    from cloudscraper import CloudScraper


def _cloudscraper_cls() -> type[CloudScraper]:
    from cloudscraper import CloudScraper

    return CloudScraper


def _normalize_headers(headers: Any) -> dict[str, str]:
    if headers is None:
        return {}
    return {str(k): str(v) for k, v in headers.items()}


def _normalize_cookies(jar: Any) -> dict[str, str]:
    if jar is None:
        return {}
    try:
        return {cookie.name: cookie.value for cookie in jar}
    except (AttributeError, TypeError):
        return {}


def response_from_cloudscraper(
    upstream: RequestsResponse,
    *,
    engine: EngineId = "cloudscraper",
    attempts: tuple[str, ...] = (),
) -> Response:
    """Build StealthPlex Response from requests/cloudscraper Response."""
    content: bytes = upstream.content or b""
    encoding = upstream.encoding or "utf-8"
    return Response(
        status_code=int(upstream.status_code),
        headers=_normalize_headers(upstream.headers),
        content=content,
        text=content.decode(encoding, errors="replace"),
        url=str(upstream.url),
        cookies=_normalize_cookies(upstream.cookies),
        engine=engine,
        handle=upstream,
        attempts=attempts,
        cookie_list=cookies_from_browser(upstream.cookies),
    )


class CloudscraperEngine:
    """cloudscraper engine adapter; create_scraper() session for fallback chain."""

    def __init__(self) -> None:
        self._scraper: CloudScraper | None = None

    @property
    def id(self) -> EngineId:
        return "cloudscraper"

    @property
    def scraper(self) -> CloudScraper:
        if self._scraper is None:
            self._scraper = _cloudscraper_cls().create_scraper()
        return self._scraper

    @property
    def kind(self) -> EngineKind:
        """Return engine kind http."""
        return "http"

    def installed(self) -> bool:
        """Return True when cloudscraper package is installed."""
        return is_importable("cloudscraper")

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
        """Perform HTTP request via cloudscraper CloudScraper session."""
        skip = BROWSER_OPTIONS | {"stream"}
        req_kwargs: dict[str, Any] = {k: v for k, v in kwargs.items() if k not in skip}
        headers = merge_identity(headers, identity)
        if headers is not None:
            req_kwargs["headers"] = headers
        if proxy is not None:
            req_kwargs["proxies"] = {"http": proxy, "https": proxy}
        req_kwargs["cookies"] = cookie_jar(url, cookies, cookie_list)
        if params is not None:
            req_kwargs["params"] = params
        if data is not None:
            req_kwargs["data"] = data
        if json is not None:
            req_kwargs["json"] = json
        if timeout is not None:
            req_kwargs["timeout"] = timeout

        upstream = self.scraper.request(method.upper(), url, **req_kwargs)
        return response_from_cloudscraper(upstream, attempts=(self.id,))
