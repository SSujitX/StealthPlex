from __future__ import annotations

from typing import Any, Literal, overload

from StealthPlex.engines.camoucat import CamoucatProxy
from StealthPlex.engines.cloudscraper import CloudscraperProxy
from StealthPlex.engines.curl_cffi import CurlCffiProxy
from StealthPlex.engines.docs import apply_fetch_doc
from StealthPlex.engines.scrapling import ScraplingProxy
from StealthPlex.engines.seleniumbase import SeleniumBaseProxy
from StealthPlex.engines.wreq import WreqProxy
from StealthPlex.exceptions import EngineNotImplemented, EngineUnavailable, FetchConfigError
from StealthPlex.fallback_client import AsyncFallbackClient, FallbackClient
from StealthPlex.types import EngineId

_PROXIES: dict[str, type[Any]] = {
    "curl_cffi": CurlCffiProxy,
    "wreq": WreqProxy,
    "cloudscraper": CloudscraperProxy,
    "seleniumbase": SeleniumBaseProxy,
    "scrapling": ScraplingProxy,
    "camoucat": CamoucatProxy,
}


@overload
def Fetch(*, engine: Literal["curl_cffi"]) -> CurlCffiProxy: ...


@overload
def Fetch(*, engine: Literal["wreq"]) -> WreqProxy: ...


@overload
def Fetch(*, engine: Literal["cloudscraper"]) -> CloudscraperProxy: ...


@overload
def Fetch(*, engine: Literal["seleniumbase"]) -> SeleniumBaseProxy: ...


@overload
def Fetch(*, engine: Literal["scrapling"]) -> ScraplingProxy: ...


@overload
def Fetch(*, engine: Literal["camoucat"]) -> CamoucatProxy: ...


@overload
def Fetch(
    *,
    engine: None = None,
    fallback: list[EngineId] | None = None,
    proxy: str | None = None,
    headless: bool | None = None,
    browser_timeout: float = 90.0,
    remember: bool = True,
    progress: bool | None = None,
) -> FallbackClient: ...


def Fetch(
    *,
    engine: EngineId | None = None,
    fallback: list[EngineId] | None = None,
    proxy: str | None = None,
    headless: bool | None = None,
    browser_timeout: float = 90.0,
    remember: bool = True,
    progress: bool | None = None,
) -> Any:
    """Create a stealth fetch handle.

    - ``Fetch()`` — fast HTTP first; a browser starts only when the site asks for one,
      and the pass it earns is reused. Returns StealthPlex ``Response``.
    - ``Fetch(engine="curl_cffi")`` — bind one upstream library's full API.
    - ``Fetch(fallback=["wreq", "seleniumbase"])`` — custom engine order.

    ``proxy``, ``headless`` and ``browser_timeout`` belong to the client, not to ``engine=``.
    ``engine=`` and ``fallback=`` are mutually exclusive.
    """
    if engine is not None and fallback is not None:
        raise FetchConfigError("pass engine= or fallback=, not both")
    if isinstance(fallback, bool):
        raise FetchConfigError("call Fetch() for the default fallback or pass fallback=[...]")
    if engine is None:
        return FallbackClient(
            fallback=fallback, proxy=proxy, headless=headless, browser_timeout=browser_timeout,
            remember=remember, progress=progress,
        )
    if proxy is not None or headless is not None:
        raise FetchConfigError("with engine=, pass proxy and headless to the engine's own calls")
    if engine not in _PROXIES:
        raise EngineNotImplemented(engine)

    try:
        handle = _PROXIES[engine]()
    except ImportError as exc:
        raise EngineUnavailable(engine, "see README.md for install") from exc
    apply_fetch_doc(handle, engine)
    if not handle.installed():
        raise EngineUnavailable(engine, "see README.md for install")
    return handle


def AsyncFetch(
    *,
    fallback: list[EngineId] | None = None,
    proxy: str | None = None,
    headless: bool | None = None,
    browser_timeout: float = 90.0,
    remember: bool = True,
    progress: bool | None = None,
) -> AsyncFallbackClient:
    """Create the async twin of ``Fetch()``: ``page = await AsyncFetch().get(url)``."""
    return AsyncFallbackClient(
        fallback=fallback, proxy=proxy, headless=headless, browser_timeout=browser_timeout,
        remember=remember, progress=progress,
    )
