from typing import Literal, overload

from StealthPlex.engines.camoucat.proxy import CamoucatProxy
from StealthPlex.engines.cloudscraper.proxy import CloudscraperProxy
from StealthPlex.engines.curl_cffi.proxy import CurlCffiProxy
from StealthPlex.engines.seleniumbase.proxy import SeleniumBaseProxy
from StealthPlex.engines.scrapling.proxy import ScraplingProxy
from StealthPlex.engines.wreq.proxy import WreqProxy
from StealthPlex.fallback_client import AsyncFallbackClient, FallbackClient
from StealthPlex.types import EngineId


@overload
def Fetch(*, engine: Literal["curl_cffi"]) -> CurlCffiProxy: ...


@overload
def Fetch(*, engine: Literal["wreq"]) -> WreqProxy: ...


@overload
def Fetch(*, engine: Literal["cloudscraper"]) -> CloudscraperProxy: ...


@overload
def Fetch(*, engine: Literal["scrapling"]) -> ScraplingProxy: ...


@overload
def Fetch(*, engine: Literal["seleniumbase"]) -> SeleniumBaseProxy: ...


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
) -> FallbackClient:
    """Create a stealth fetch handle.

    - ``Fetch()`` — fast HTTP first; a browser starts only when the site asks for one,
      and the pass it earns is reused. Returns StealthPlex ``Response``.
    - ``Fetch(engine=...)`` — bind one upstream library's full API.
    - ``Fetch(fallback=[...])`` — custom engine order.
    """
    ...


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
    ...
