from __future__ import annotations

from typing import TYPE_CHECKING, Any

from StealthPlex.browsers import has_chrome, run_in_thread, virtual_display, with_params
from StealthPlex.cookies import cookies_from_browser, request_cookies
from StealthPlex.engines.base import is_importable
from StealthPlex.exceptions import EngineUnavailable
from StealthPlex.identity import Cookie, Identity
from StealthPlex.response import Response
from StealthPlex.types import EngineId, EngineKind

if TYPE_CHECKING:
    from scrapling.engines.toolbelt.custom import Response as ScraplingResponse


def _import_stealthy_fetcher() -> Any:
    """Import scrapling StealthyFetcher; raises ImportError when extra is missing."""
    from scrapling.fetchers import StealthyFetcher

    return StealthyFetcher


def _normalize_headers(headers: Any) -> dict[str, str]:
    """Convert headers mapping to plain str dict."""
    if headers is None:
        return {}
    if hasattr(headers, "items"):
        return {str(k): str(v) for k, v in headers.items()}
    return {}


def response_from_scrapling(
    upstream: ScraplingResponse,
    *,
    engine: EngineId = "scrapling",
    attempts: tuple[str, ...] = (),
) -> Response:
    """Build StealthPlex Response from Scrapling Response."""
    content: bytes = upstream.body or b""
    received = cookies_from_browser(upstream.cookies)
    encoding: str = getattr(upstream, "encoding", None) or "utf-8"
    try:
        text = content.decode(encoding, errors="replace")
    except Exception:
        text = ""
    return Response(
        status_code=int(upstream.status),
        headers=_normalize_headers(upstream.headers),
        content=content,
        text=text,
        url=str(upstream.url),
        cookies={cookie.name: cookie.value for cookie in received},
        engine=engine,
        handle=upstream,
        attempts=attempts,
        identity=_identity(upstream),
        cookie_list=received,
    )


def _identity(upstream: ScraplingResponse) -> Identity | None:
    """Read the browser identity from the headers the browser really sent."""
    sent = {k.lower(): v for k, v in _normalize_headers(upstream.request_headers).items()}
    if "user-agent" not in sent:
        return None
    hints = {k: v for k, v in sent.items() if k.startswith("sec-ch-ua")}
    return Identity(sent["user-agent"], hints)


class ScraplingEngine:
    """scrapling engine adapter using StealthyFetcher for StealthPlex fallback chain."""

    @property
    def id(self) -> EngineId:
        """Return engine identifier scrapling."""
        return "scrapling"

    @property
    def kind(self) -> EngineKind:
        """Return engine kind browser."""
        return "browser"

    def installed(self) -> bool:
        """Return True when scrapling and its browser driver are installed."""
        return is_importable("scrapling") and is_importable("patchright")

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
        headless: bool | None = None,
        solve_cloudflare: bool = True,
        **kwargs: Any,
    ) -> Response:
        """Fetch URL via StealthyFetcher and solve Cloudflare; browser-based, GET only."""
        if method.upper() not in ("GET", "HEAD"):
            raise NotImplementedError(
                f"scrapling is browser-based; {method.upper()} not supported"
            )
        fetcher = _import_stealthy_fetcher()
        options: dict[str, Any] = {
            "solve_cloudflare": solve_cloudflare,
            "real_chrome": has_chrome(),
            "timeout": int((timeout or 60.0) * 1000),
            "cookies": [_browser_cookie(c) for c in (*cookie_list, *request_cookies(url, cookies))],
        }
        if proxy is not None:
            options["proxy"] = proxy
        target = with_params(url, params)

        def fetch() -> Response:
            with virtual_display() as visible:
                hidden = headless if headless is not None else not visible
                return response_from_scrapling(
                    fetcher.fetch(target, headless=hidden, **options), attempts=(self.id,)
                )

        try:
            return run_in_thread(fetch)
        except Exception as exc:
            if "Executable doesn't exist" in str(exc):
                hint = "no browser found; install Google Chrome or run: "
                raise EngineUnavailable(
                    self.id, hint + "python -m StealthPlex install scrapling"
                ) from exc
            raise


def _browser_cookie(cookie: Cookie) -> dict[str, Any]:
    """Convert a Cookie to the form Playwright based browsers take."""
    return {
        "name": cookie.name,
        "value": cookie.value,
        "domain": cookie.domain if cookie.host_only else f".{cookie.domain}",
        "path": cookie.path,
        "secure": cookie.secure,
    }
