from __future__ import annotations

import json as json_module
import os
import time
from contextlib import suppress
from typing import Any
from urllib.parse import unquote, urlsplit

from StealthPlex.browsers import run_in_thread, virtual_display, with_params
from StealthPlex.cookies import cookie_matches, cookies_from_browser, request_cookies
from StealthPlex.engines.base import is_importable
from StealthPlex.exceptions import FetchError
from StealthPlex.identity import Cookie, Identity
from StealthPlex.response import Response
from StealthPlex.types import EngineId, EngineKind

_CHALLENGE = "_cf_chl_opt"
_BRANDS_JS = "JSON.stringify(navigator.userAgentData || null)"
_STATUS_JS = (
    "(performance.getEntriesByType('navigation')[0] || {}).responseStatus || 0"
)
# Which document is open: its start time, or 0 while it still loads.
_DOCUMENT_JS = "document.readyState === 'loading' ? 0 : performance.timeOrigin"
_BAD_CRED_CHARS = frozenset(':@\"\\\r\n')


def _proxy_options(proxy: str) -> dict[str, Any]:
    """Translate a proxy URL into the options seleniumbase cdp_util supports."""
    try:
        parts = urlsplit(proxy if "://" in proxy else f"http://{proxy}")
        port = parts.port
    except ValueError:
        raise FetchError("seleniumbase received an invalid proxy URL") from None
    scheme = parts.scheme.lower()
    if scheme == "socks5h":
        scheme = "socks5"
    if scheme not in ("http", "https", "socks5"):
        raise FetchError(f"seleniumbase does not support {scheme!r} proxies")
    host = parts.hostname
    if not host or port is None:
        raise FetchError("seleniumbase proxy must include a host and port")
    if ":" in host:
        raise FetchError("seleniumbase does not support IPv6 proxy hosts")
    has_auth = parts.username is not None or parts.password is not None
    if has_auth:
        if scheme == "socks5":
            raise FetchError("seleniumbase does not support authenticated socks5 proxies")
        user = unquote(parts.username or "")
        password = unquote(parts.password or "")
        if any(ch in _BAD_CRED_CHARS for ch in user + password):
            raise FetchError(
                "seleniumbase proxy credentials cannot contain ':', '@', quotes, "
                "backslashes, or newlines"
            )
        target = f"https://{host}:{port}" if scheme == "https" else f"{host}:{port}"
        return {"proxy": f"{user}:{password}@{target}"}
    if scheme == "http":
        return {"proxy": f"{host}:{port}"}
    if scheme == "https":
        return {"browser_args": [f"--proxy-server=https://{host}:{port}"]}
    if host != "localhost" and "." not in host:
        return {"browser_args": [f"--proxy-server=socks5://{host}:{port}"]}
    return {"proxy": f"socks5://{host}:{port}"}


def _start_browser(**options: Any) -> Any:
    """Open Chrome in direct CDP mode; raises ImportError when extra is missing."""
    from seleniumbase import sb_cdp

    return sb_cdp.Chrome("about:blank", **options)


def _identity(sb: Any) -> Identity:
    """Read user agent and client hints from the running browser."""
    hints: dict[str, str] = {}
    with suppress(Exception):
        found = json_module.loads(sb.evaluate(_BRANDS_JS)) or {}
        brands = ", ".join(f'"{b["brand"]}";v="{b["version"]}"' for b in found["brands"])
        hints = {
            "sec-ch-ua": brands,
            "sec-ch-ua-mobile": "?1" if found["mobile"] else "?0",
            "sec-ch-ua-platform": f'"{found["platform"]}"',
        }
    return Identity(str(sb.get_user_agent()), hints)


def _wait_for_page(sb: Any, seconds: float, *, solve: bool) -> str:
    """Return the page source once the challenge is gone or time is up."""
    deadline = time.monotonic() + seconds
    next_click = time.monotonic() + 2.0
    source = ""
    while True:
        with suppress(Exception):
            opened = sb.evaluate(_DOCUMENT_JS)
            source = sb.get_page_source() or source
            # A passed check loads the next page, maybe just while its source is read.
            whole = isinstance(opened, (int, float)) and opened > 0
            if whole and _CHALLENGE not in source and sb.evaluate(_DOCUMENT_JS) == opened:
                return source
        if time.monotonic() >= deadline:
            return source
        if solve and time.monotonic() >= next_click:
            with suppress(Exception):
                sb.solve_captcha()
            next_click = time.monotonic() + 4.0
        time.sleep(0.4)


def _refuse_downloads(sb: Any) -> None:
    """Stop Chrome from saving files in the folder the program runs in."""
    from mycdp import browser

    with suppress(Exception):
        sb.loop.run_until_complete(sb.page.send(browser.set_download_behavior("deny")))


def _set_cookies(sb: Any, cookies: tuple[Cookie, ...]) -> None:
    """Give the browser the cookies that belong to the page, with their scope."""
    from mycdp import network

    if not cookies:
        return
    params = [
        network.CookieParam(
            name=c.name, value=c.value, path=c.path, secure=c.secure,
            domain=c.domain if c.host_only else f".{c.domain}",
        )
        for c in cookies
    ]
    sb.loop.run_until_complete(sb.page.send(network.set_cookies(params)))


class SeleniumBaseEngine:
    """seleniumbase engine adapter; direct CDP browser for StealthPlex fallback chain."""

    @property
    def id(self) -> EngineId:
        """Return engine identifier seleniumbase."""
        return "seleniumbase"

    @property
    def kind(self) -> EngineKind:
        """Return engine kind browser."""
        return "browser"

    def installed(self) -> bool:
        """Return True when seleniumbase package is installed."""
        return is_importable("seleniumbase")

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
        solve_captcha: bool = True,
        solve_cloudflare: bool = True,
        **kwargs: Any,
    ) -> Response:
        """Fetch URL in Chrome and pass the challenge; browser-based, GET/HEAD only."""
        if method.upper() not in ("GET", "HEAD"):
            raise NotImplementedError(
                f"seleniumbase is browser-based; {method.upper()} not supported"
            )
        target = with_params(url, params)
        known = (*cookie_list, *request_cookies(url, cookies))
        solve = solve_captcha and solve_cloudflare
        options: dict[str, Any] = {}
        if proxy is not None:
            options.update(_proxy_options(proxy))
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            options["sandbox"] = False

        def fetch() -> Response:
            with virtual_display() as visible:
                hidden = headless if headless is not None else not visible
                sb = _start_browser(headless=hidden, headed=not hidden, **options)
                try:
                    _refuse_downloads(sb)
                    _set_cookies(sb, known)
                    sb.get(target)
                    text = _wait_for_page(sb, timeout or 60.0, solve=solve)
                    return self._response(sb, text, target)
                finally:
                    with suppress(Exception):
                        sb.driver.stop()
                    with suppress(OSError):
                        os.rmdir("downloaded_files")

        return run_in_thread(fetch)

    def _response(self, sb: Any, text: str, target: str) -> Response:
        """Build StealthPlex Response from the open page."""
        if str(sb.evaluate("document.URL")).startswith("chrome-error:"):
            raise RuntimeError("the browser could not load the page")
        final_url = str(sb.get_current_url() or target)
        found = cookies_from_browser(sb.get_all_cookies())
        status = 0
        with suppress(Exception):
            status = int(sb.evaluate(_STATUS_JS))
        return Response(
            status_code=status or 200,
            headers={},
            content=text.encode("utf-8", errors="replace"),
            text=text,
            url=final_url,
            cookies={c.name: c.value for c in found if cookie_matches(c, final_url)},
            engine=self.id,
            handle=None,
            attempts=(self.id,),
            identity=_identity(sb),
            cookie_list=found,
        )
